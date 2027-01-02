use noct_ioport::IOPort;
use noct_logger::qemu_log;
use noct_pci::bar::BARType;

use super::dma_prdt::Prdt;
use crate::{
    ATADrive, atapi,
    commands::{ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, ATAPI_PKT_DMA},
    drive::AtaPhysicalDrive,
    error::{ATAIOResult, AtaError, AtaIoError},
    flags::{ATA_SR_DF, ATA_SR_ERR},
    io::ATAIO,
    regs::{
        ATA_REG_COMMAND, ATA_REG_ERROR, ATA_REG_HDDEVSEL, ATA_REG_LBA0, ATA_REG_LBA1, ATA_REG_LBA2,
        ATA_REG_SECCOUNT0, ATA_REG_STATUS,
    },
};

/// Start the DMA transfer.
pub const BM_CMD_START: u8 = 0x01;
/// Transfer direction (device -> memory).
pub const BM_CMD_DIR_READ: u8 = 0x08;

/// Flag: The controller reported an error.
pub const BM_STATUS_ERROR: u8 = 0x02;
/// Flag: The transfer finished.
pub const BM_STATUS_INT: u8 = 0x04;

/// It turns out that ATAPI drives can transfer at most 63 KiB per PIO block.
const ATAPI_MAX_BCL: usize = 63 * 1024;

pub(super) static DMA_IO_PORT: spin::Once<u16> = spin::Once::new();

pub fn init() -> Result<(), ()> {
    if DMA_IO_PORT.get().is_some() {
        return Ok(());
    }

    let devices = noct_pci::devices();

    for device in devices.iter() {
        // IDE controller (class 0x01, subclass 0x01).
        if device.class != 0x01 || device.subclass != 0x01 {
            continue;
        }

        let Some(bar4) = device.read_bar(4) else {
            continue;
        };

        if bar4.bar_type != BARType::IO || bar4.length < 16 {
            continue;
        }

        let Ok(base) = u16::try_from(bar4.address) else {
            continue;
        };

        qemu_log!(
            "Found ATA DMA controller: {:04x}:{:04x} at {:02x}:{:02x}",
            device.vendor,
            device.device,
            device.bus,
            device.slot
        );
        qemu_log!("BAR4: {bar4:08x?}");

        device.enable_bus_mastering();
        DMA_IO_PORT.call_once(|| base);

        return Ok(());
    }

    qemu_log!("Cannot find ATA DMA controller by PCI.");
    Err(())
}

pub struct ATADMA<'a> {
    pub(super) drive: &'a mut AtaPhysicalDrive,
}

impl ATAIO for ATADMA<'_> {
    fn read(&mut self, lba: u64, output: &mut [u8]) -> ATAIOResult<()> {
        self::read48(self.drive, lba, output)
    }

    fn write(&mut self, lba: u64, input: &[u8]) -> ATAIOResult<()> {
        self::write48(self.drive, lba, input)
    }
}

pub fn fill_prdt(prdt: &mut Prdt, buffer: &[u8]) -> Result<(), ()> {
    prdt.clear();

    let page_size = noct_mem::get_page_size();
    let mut offset = 0;
    let mut index = 0;

    // Split at virtual page boundaries: every entry then describes memory
    // that stays inside a single (physically contiguous) page.
    while offset < buffer.len() {
        let virt_addr = buffer.as_ptr().addr() + offset;
        let offset_in_page = virt_addr & (page_size - 1);
        let chunk_len = (page_size - offset_in_page).min(buffer.len() - offset);

        let buf_phys = noct_mem::paging::virt2phys_precise(virt_addr).ok_or(())?;

        let is_last = offset + chunk_len == buffer.len();

        prdt.set(
            index,
            buf_phys.try_into().map_err(|_| ())?,
            chunk_len.try_into().map_err(|_| ())?,
            is_last,
        )?;

        offset += chunk_len;
        index += 1;
    }

    Ok(())
}

fn wait_for_dma(dma: &IOPort, pio: IOPort) -> ATAIOResult<()> {
    let mut timeout = 10_000_000usize;

    loop {
        let status = unsafe { dma.offset(2).read8() };

        if (status & BM_STATUS_ERROR) != 0 {
            return Err(AtaIoError::ControllerError(AtaError::ErrorSet(unsafe {
                pio.offset(ATA_REG_ERROR).read8()
            })));
        }

        if (status & BM_STATUS_INT) != 0 {
            break;
        }

        if timeout == 0 {
            return Err(AtaIoError::ControllerError(AtaError::TimedOut));
        }

        timeout -= 1;

        unsafe { core::arch::asm!("pause") };
    }

    // Wait for the device to leave BSY before looking at its status.
    crate::ide_poll_bsy(pio.addr(), 65535).map_err(AtaIoError::ControllerError)?;

    // Check for error.
    let ide_status = unsafe { pio.offset(ATA_REG_STATUS).read8() };

    if (ide_status & (ATA_SR_ERR | ATA_SR_DF)) != 0 {
        return Err(AtaIoError::ControllerError(AtaError::ErrorSet(unsafe {
            pio.offset(ATA_REG_ERROR).read8()
        })));
    }

    Ok(())
}

pub fn read_atapi(drv: &mut AtaPhysicalDrive, lba: u64, output: &mut [u8]) -> ATAIOResult<()> {
    let block_size = drv.block_size;

    if block_size == 0 || !output.len().is_multiple_of(block_size) {
        return Err(AtaIoError::InvalidBuffer);
    }

    let sector_count = output.len() / block_size;

    if sector_count == 0 {
        return Ok(());
    }

    if lba > u32::MAX as u64 || lba.checked_add(sector_count as u64).is_none() {
        return Err(AtaIoError::InvalidLBA);
    }

    if sector_count > u32::MAX as usize {
        return Err(AtaIoError::InvalidBuffer);
    }

    let dma = drv
        .dma_io_port()
        .ok_or(AtaIoError::DMAControllerNotInitialized)?;

    let page_size = noct_mem::get_page_size();
    // Entry count
    let prdt_entries = drv
        .prdt
        .as_ref()
        .map(|prdt| prdt.entry_count())
        .ok_or(AtaIoError::DMAControllerNotInitialized)?;

    // Leave one entry of slack for buffers that do not start page-aligned.
    let max_transfer_bytes = prdt_entries.saturating_sub(1) * page_size;
    let max_sectors = (max_transfer_bytes / block_size).max(1);

    let mut current_lba = lba;
    let mut remaining = sector_count;

    // Transfer block by block.
    while remaining > 0 {
        let this_sectors = remaining.min(max_sectors);
        let byte_offset = (sector_count - remaining) * block_size;
        let chunk = &mut output[byte_offset..byte_offset + this_sectors * block_size];

        let prdt_phys = {
            let prdt = drv
                .prdt
                .as_mut()
                .ok_or(AtaIoError::DMAControllerNotInitialized)?;

            fill_prdt(prdt, chunk).map_err(|_| AtaIoError::InvalidBuffer)?;

            prdt.phys()
        };

        let byte_count_limit = (this_sectors * block_size).min(ATAPI_MAX_BCL);
        let byte_count_limit = (byte_count_limit + 1) & !1;

        atapi::prepare_packet(drv, ATAPI_PKT_DMA, byte_count_limit as u16);

        unsafe {
            // Clear stale interrupt/error flags.
            dma.offset(2).write8(BM_STATUS_INT | BM_STATUS_ERROR);
            // Load the PRD table.
            dma.offset(4).write32(prdt_phys);
            // Select the direction, making sure START is clear.
            dma.offset(0).write8(BM_CMD_DIR_READ);
        }

        // Use "procedural" CDB generation.
        let cdb = atapi::build_read_cdb(current_lba as u32, this_sectors as u32);

        let transfer_result = atapi::issue_packet(drv, &atapi::cdb_to_words(&cdb))
            .map_err(AtaIoError::ControllerError)
            .and_then(|_| {
                unsafe { dma.offset(0).write8(BM_CMD_DIR_READ | BM_CMD_START) };

                wait_for_dma(&dma, drv.pio_port())
            });

        unsafe {
            dma.offset(0).write8(0);
            dma.offset(2).write8(BM_STATUS_INT | BM_STATUS_ERROR);
        }

        transfer_result?;

        current_lba += this_sectors as u64;
        remaining -= this_sectors;
    }

    Ok(())
}

pub fn read48(drv: &mut AtaPhysicalDrive, lba: u64, output: &mut [u8]) -> ATAIOResult<()> {
    let block_size = drv.block_size;

    if block_size == 0 || !output.len().is_multiple_of(block_size) {
        return Err(AtaIoError::InvalidBuffer);
    }

    let mut sector_count = output.len() / block_size;

    if sector_count * block_size > output.len() {
        return Err(AtaIoError::InvalidBuffer);
    }

    if lba.checked_add(sector_count as _).is_none() {
        return Err(AtaIoError::InvalidLBA);
    }

    if (lba + sector_count as u64) > drv.info().max_lba().saturating_add(1) {
        return Err(AtaIoError::InvalidLBA);
    }

    let pio = drv.pio_port();
    let dma = match drv.dma_io_port() {
        Some(port) => port,
        None => return Err(AtaIoError::DMAControllerNotInitialized),
    };
    let prdt = drv.prdt.as_mut().unwrap();

    fill_prdt(prdt, output).map_err(|_| AtaIoError::InvalidBuffer)?;

    let max_sectors_per_transfer = 65536;
    let mut current_lba = lba;

    while sector_count != 0 {
        // In sectors.
        let readsize = if sector_count >= max_sectors_per_transfer {
            max_sectors_per_transfer
        } else {
            sector_count
        };

        let lbas = [
            (current_lba & 0xff) as u8,
            (current_lba >> 8) as u8,
            (current_lba >> 16) as u8,
            (current_lba >> 24) as u8,
            (current_lba >> 32) as u8,
            (current_lba >> 40) as u8,
        ];

        let controller_read_size = if readsize == max_sectors_per_transfer {
            0
        } else {
            readsize
        };

        unsafe {
            dma.offset(0).write8(BM_CMD_DIR_READ);
            dma.offset(2).write8(BM_STATUS_INT | BM_STATUS_ERROR);
            dma.offset(4).write32(prdt.phys());

            pio.offset(ATA_REG_HDDEVSEL)
                .write8(0x40 + ((matches!(drv.drive, ATADrive::Slave) as u8) << 4));
            pio.offset(ATA_REG_SECCOUNT0)
                .write8((controller_read_size >> 8) as u8);
            pio.offset(ATA_REG_LBA0).write8(lbas[3]);
            pio.offset(ATA_REG_LBA1).write8(lbas[4]);
            pio.offset(ATA_REG_LBA2).write8(lbas[5]);
            pio.offset(ATA_REG_SECCOUNT0)
                .write8((controller_read_size & 0xff) as u8);
            pio.offset(ATA_REG_LBA0).write8(lbas[0]);
            pio.offset(ATA_REG_LBA1).write8(lbas[1]);
            pio.offset(ATA_REG_LBA2).write8(lbas[2]);
            pio.offset(ATA_REG_COMMAND).write8(ATA_CMD_READ_DMA_EXT);

            super::ide_poll_drq(pio.addr(), 65535).unwrap();

            dma.write8(BM_CMD_DIR_READ | BM_CMD_START);
        }

        super::ide_poll_bsy(pio.addr(), 65535).unwrap();

        let status_port = dma.offset(2);

        loop {
            let st = unsafe { status_port.read8() };

            if (st & BM_STATUS_INT) != 0 {
                break;
            }
        }

        unsafe { dma.write8(0) };

        sector_count -= readsize;
        current_lba += readsize as u64;
    }

    Ok(())
}

pub fn write48(drv: &mut AtaPhysicalDrive, lba: u64, input: &[u8]) -> ATAIOResult<()> {
    let block_size = drv.block_size;

    if block_size == 0 || !input.len().is_multiple_of(block_size) {
        return Err(AtaIoError::InvalidBuffer);
    }

    let mut sector_count = input.len() / block_size;

    if sector_count * block_size > input.len() {
        return Err(AtaIoError::InvalidBuffer);
    }

    if lba.checked_add(sector_count as _).is_none() {
        return Err(AtaIoError::InvalidLBA);
    }

    if (lba + sector_count as u64) > drv.info().max_lba().saturating_add(1) {
        return Err(AtaIoError::InvalidLBA);
    }

    let pio = drv.pio_port();
    let dma = match drv.dma_io_port() {
        Some(port) => port,
        None => return Err(AtaIoError::DMAControllerNotInitialized),
    };
    let prdt = drv.prdt.as_mut().unwrap();

    fill_prdt(prdt, input).map_err(|_| AtaIoError::InvalidBuffer)?;

    let max_sectors_per_transfer = 65536;
    let mut current_lba = lba;

    while sector_count != 0 {
        // In sectors.
        let readsize = if sector_count >= max_sectors_per_transfer {
            max_sectors_per_transfer
        } else {
            sector_count
        };

        let lbas = [
            (current_lba & 0xff) as u8,
            (current_lba >> 8) as u8,
            (current_lba >> 16) as u8,
            (current_lba >> 24) as u8,
            (current_lba >> 32) as u8,
            (current_lba >> 40) as u8,
        ];

        let controller_read_size = if readsize == max_sectors_per_transfer {
            0
        } else {
            readsize
        };

        unsafe {
            dma.offset(0).write8(0); // No Read flag - it's Write.
            dma.offset(2).write8(BM_STATUS_INT | BM_STATUS_ERROR);
            dma.offset(4).write32(prdt.phys());

            pio.offset(ATA_REG_HDDEVSEL)
                .write8(0x40 + ((matches!(drv.drive, ATADrive::Slave) as u8) << 4));
            pio.offset(ATA_REG_SECCOUNT0)
                .write8((controller_read_size >> 8) as u8);
            pio.offset(ATA_REG_LBA0).write8(lbas[3]);
            pio.offset(ATA_REG_LBA1).write8(lbas[4]);
            pio.offset(ATA_REG_LBA2).write8(lbas[5]);
            pio.offset(ATA_REG_SECCOUNT0)
                .write8((controller_read_size & 0xff) as u8);
            pio.offset(ATA_REG_LBA0).write8(lbas[0]);
            pio.offset(ATA_REG_LBA1).write8(lbas[1]);
            pio.offset(ATA_REG_LBA2).write8(lbas[2]);
            pio.offset(ATA_REG_COMMAND).write8(ATA_CMD_WRITE_DMA_EXT);

            super::ide_poll_drq(pio.addr(), 65535).unwrap();

            dma.write8(BM_CMD_START);
        }

        super::ide_poll_bsy(pio.addr(), 65535).unwrap();

        let status_port = dma.offset(2);

        loop {
            let st = unsafe { status_port.read8() };

            if (st & BM_STATUS_INT) != 0 {
                break;
            }
        }

        unsafe { dma.offset(0).write8(0) };

        sector_count -= readsize;
        current_lba += readsize as u64;
    }

    Ok(())
}
