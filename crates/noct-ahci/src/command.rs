use core::sync::atomic::{Ordering, compiler_fence};

use noct_dma::DmaMemory;
use noct_logger::qemu_log;
use noct_mmio::MmioRegion;

use crate::{
    error::AhciError,
    fis::{FisRegH2D, FisType},
    hba::{CommandHeader, CommandTable, PortMemory, PrdtEntry},
    info::DeviceInfo,
    memory::fill_prdt,
    port::{Port, PortState, read_register, write_register},
    protocol::{
        ATA_CMD_IDENTIFY, ATA_CMD_IDENTIFY_PACKET, ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT,
        ATA_IDENT_MAX_LBA_EXT_HIGH, ATA_IDENT_MAX_LBA_EXT_LOW,
    },
    regs::{COMMAND_SLOT_COUNT, PortCommand, TaskFileData, port as port_registers},
};

pub(crate) const H2D_FIS_LENGTH_DWORDS: u8 = 5;
const WAIT_READY_SPIN_LIMIT: u32 = 1_000_000;
const COMMAND_SPIN_LIMIT: u32 = 10_000;

pub(crate) fn identify(
    mmio: &MmioRegion,
    port: &Port,
    slot_count: u8,
    is_atapi: bool,
) -> Result<DeviceInfo, AhciError> {
    let buffer = DmaMemory::zeroed(512)?;
    let mut state = port.lock_state();
    let slot = free_command_slot(mmio, port.index(), slot_count)? as usize;

    {
        let (header, table) = prepare_slot(&mut state, slot);

        header.flags.set_command_fis_length(H2D_FIS_LENGTH_DWORDS);
        header.flags.set_prefetchable(true);

        let fis = prepare_h2d_fis(table);
        fis.command = if is_atapi {
            ATA_CMD_IDENTIFY_PACKET
        } else {
            ATA_CMD_IDENTIFY
        };

        fill_prdt(header, table, &buffer, 0, buffer.len())?;
    }

    compiler_fence(Ordering::Release);
    send_command(mmio, port.index(), slot as u8)?;
    compiler_fence(Ordering::Acquire);

    let data = buffer.as_slice();
    let identify_word = |word: usize| {
        let offset = word * 2;

        u16::from_le_bytes([data[offset], data[offset + 1]])
    };

    let sector_count = identify_word(ATA_IDENT_MAX_LBA_EXT_LOW) as u64
        | ((identify_word(ATA_IDENT_MAX_LBA_EXT_HIGH) as u64) << 16);

    Ok(DeviceInfo {
        sector_count,
        is_atapi,
    })
}

pub(crate) fn read_sectors(
    mmio: &MmioRegion,
    port: &Port,
    slot_count: u8,
    lba: u64,
    buffer: &mut [u8],
) -> Result<(), AhciError> {
    if port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let sector_count = validate_sector_buffer(lba, buffer)?;
    let dma = DmaMemory::zeroed(buffer.len())?;
    let mut state = port.lock_state();
    let slot = free_command_slot(mmio, port.index(), slot_count)? as usize;

    {
        let (header, table) = prepare_slot(&mut state, slot);
        prepare_rw_command(header, table, lba, sector_count, false, &dma)?;
    }

    compiler_fence(Ordering::Release);
    send_command(mmio, port.index(), slot as u8)?;
    compiler_fence(Ordering::Acquire);
    buffer.copy_from_slice(dma.as_slice());

    Ok(())
}

pub(crate) fn write_sectors(
    mmio: &MmioRegion,
    port: &Port,
    slot_count: u8,
    lba: u64,
    buffer: &[u8],
) -> Result<(), AhciError> {
    if port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let sector_count = validate_sector_buffer(lba, buffer)?;
    let mut dma = DmaMemory::zeroed(buffer.len())?;
    dma.as_mut_slice().copy_from_slice(buffer);

    let mut state = port.lock_state();
    let slot = free_command_slot(mmio, port.index(), slot_count)? as usize;

    {
        let (header, table) = prepare_slot(&mut state, slot);
        prepare_rw_command(header, table, lba, sector_count, true, &dma)?;
    }

    compiler_fence(Ordering::Release);
    send_command(mmio, port.index(), slot as u8)?;

    Ok(())
}

fn validate_sector_buffer(lba: u64, buffer: &[u8]) -> Result<u16, AhciError> {
    if lba >= (1u64 << 48) {
        return Err(AhciError::InvalidLba);
    }

    if buffer.is_empty() || !buffer.len().is_multiple_of(512) {
        return Err(AhciError::InvalidBuffer);
    }

    let sector_count = buffer.len() / 512;
    if sector_count > u16::MAX as usize {
        return Err(AhciError::InvalidSectorCount);
    }

    Ok(sector_count as u16)
}

fn prepare_rw_command(
    header: &mut CommandHeader,
    table: &mut CommandTable,
    lba: u64,
    sector_count: u16,
    write: bool,
    dma: &DmaMemory,
) -> Result<(), AhciError> {
    header.flags.set_command_fis_length(H2D_FIS_LENGTH_DWORDS);
    header.flags.set_write(write);

    let fis = prepare_h2d_fis(table);
    fis.command = if write {
        ATA_CMD_WRITE_DMA_EXT
    } else {
        ATA_CMD_READ_DMA_EXT
    };
    fis.lba0 = lba as u8;
    fis.lba1 = (lba >> 8) as u8;
    fis.lba2 = (lba >> 16) as u8;
    fis.lba3 = (lba >> 24) as u8;
    fis.lba4 = (lba >> 32) as u8;
    fis.lba5 = (lba >> 40) as u8;
    fis.device = 1 << 6;
    fis.count_low = sector_count as u8;
    fis.count_high = (sector_count >> 8) as u8;

    fill_prdt(header, table, dma, 0, dma.len())?;

    Ok(())
}

pub(crate) fn prepare_slot(
    state: &mut PortState,
    slot: usize,
) -> (&mut CommandHeader, &mut CommandTable) {
    let port_memory = unsafe { &mut *state.memory.as_mut_ptr() };
    let PortMemory {
        command_list,
        command_tables,
        ..
    } = port_memory;

    let header = &mut command_list[slot];
    let table = &mut command_tables[slot];

    let ctba = header.ctba;
    let ctbau = header.ctbau;
    *header = CommandHeader {
        ctba,
        ctbau,
        ..Default::default()
    };

    table.cfis.fill(0);
    table.acmd.fill(0);
    table.reserved.fill(0);
    table.prdt_entry.fill(PrdtEntry::default());

    (header, table)
}

pub(crate) fn prepare_h2d_fis(table: &mut CommandTable) -> &mut FisRegH2D {
    let fis = unsafe { &mut *table.cfis.as_mut_ptr().cast::<FisRegH2D>() };

    fis.fis_type = FisType::REG_HOST_TO_DEVICE;
    fis.set_command(true);

    fis
}

pub(crate) fn free_command_slot(
    mmio: &MmioRegion,
    port_index: usize,
    slot_count: u8,
) -> Result<u8, AhciError> {
    let active = read_register(mmio, port_index, port_registers::REG_SATA_ACTIVE);
    let issued = read_register(mmio, port_index, port_registers::REG_COMMAND_ISSUE);
    let busy = active | issued;
    let limit = (slot_count as usize).min(COMMAND_SLOT_COUNT);

    for slot in 0..limit {
        if busy & (1u32 << slot) == 0 {
            return Ok(slot as u8);
        }
    }

    Err(AhciError::NoFreeCommandSlot)
}

fn wait_ready(mmio: &MmioRegion, port_index: usize) -> bool {
    let mut spin = 0u32;

    while spin < WAIT_READY_SPIN_LIMIT
        && TaskFileData::from_raw(read_register(
            mmio,
            port_index,
            port_registers::REG_TASK_FILE_DATA,
        ))
        .busy_or_data_request()
    {
        spin += 1;
        core::hint::spin_loop();
    }

    if spin == WAIT_READY_SPIN_LIMIT {
        qemu_log!("AHCI: port {} is hung", port_index);
        false
    } else {
        true
    }
}

pub(crate) fn send_command(
    mmio: &MmioRegion,
    port_index: usize,
    slot: u8,
) -> Result<(), AhciError> {
    if !wait_ready(mmio, port_index) {
        return Err(AhciError::PortHung);
    }

    write_register(
        mmio,
        port_index,
        port_registers::REG_INTERRUPT_STATUS,
        port_registers::MASK_INTERRUPT_ALL,
    );

    let slot_bit = 1u32 << slot;
    write_register(
        mmio,
        port_index,
        port_registers::REG_COMMAND_ISSUE,
        slot_bit,
    );

    let mut spin = 0u32;

    loop {
        if spin > COMMAND_SPIN_LIMIT {
            return Err(AhciError::CommandTimeout);
        }

        if read_register(mmio, port_index, port_registers::REG_COMMAND_ISSUE) & slot_bit == 0 {
            break;
        }

        let interrupt_status =
            read_register(mmio, port_index, port_registers::REG_INTERRUPT_STATUS);

        if interrupt_status & port_registers::FLAG_INTERRUPT_TASK_FILE_ERROR != 0 {
            qemu_log!(
                "AHCI: task file error on port {} (interrupt status: {:08x})",
                port_index,
                interrupt_status
            );

            // IMPORTANT: Restart device after an error.
            // If we don't do that, the next I/O operation will hang.

            let mut command =
                PortCommand::from_raw(read_register(mmio, port_index, port_registers::REG_COMMAND));
            command.set_started(false);
            write_register(mmio, port_index, port_registers::REG_COMMAND, command.raw());

            // Wait until it stops
            while PortCommand::from_raw(read_register(
                mmio,
                port_index,
                port_registers::REG_COMMAND,
            ))
            .started()
            {
                core::hint::spin_loop();
            }

            // Start the device
            command =
                PortCommand::from_raw(read_register(mmio, port_index, port_registers::REG_COMMAND));
            command.set_started(true);
            write_register(mmio, port_index, port_registers::REG_COMMAND, command.raw());

            // Wait until it starts
            while !PortCommand::from_raw(read_register(
                mmio,
                port_index,
                port_registers::REG_COMMAND,
            ))
            .started()
            {
                core::hint::spin_loop();
            }

            return Err(AhciError::TaskFileError(interrupt_status));
        }

        spin += 1;
        core::hint::spin_loop();
    }

    Ok(())
}
