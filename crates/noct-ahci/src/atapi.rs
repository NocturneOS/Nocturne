use core::sync::atomic::{Ordering, compiler_fence};

use noct_dma::DmaMemory;

use crate::{
    command::{
        H2D_FIS_LENGTH_DWORDS, free_command_slot, prepare_h2d_fis, prepare_slot, send_command,
    },
    controller::Controller,
    error::AhciError,
    info::{AtapiCapacity, MediaStatus},
    memory::fill_prdt,
    port::Port,
    protocol::AtapiErrorCode,
    protocol::{
        ATA_CMD_PACKET, ATAPI_CMD_READ, ATAPI_CMD_READ_CAPACITY, ATAPI_CMD_READY,
        ATAPI_CMD_REQUEST_SENSE, ATAPI_CMD_START_STOP, SCSI_ASC_NOT_READY,
        SCSI_ASCQ_NR_BECOMING_READY, SCSI_SENSEKEY_NOT_READY,
    },
};

pub const ATAPI_BLOCK_SIZE: usize = 2048;
const REQUEST_SENSE_SIZE: usize = 252;
const READ_CAPACITY_RESPONSE_SIZE: usize = 64;

pub fn request_sense(controller: &Controller, port: &Port) -> Result<AtapiErrorCode, AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let mut response = [0u8; REQUEST_SENSE_SIZE];
    let mut command = [0u8; 16];
    command[0] = ATAPI_CMD_REQUEST_SENSE;
    command[4] = REQUEST_SENSE_SIZE as u8;

    send_packet_data_in(
        controller,
        port,
        &command,
        REQUEST_SENSE_SIZE as u16,
        &mut response,
    )?;

    Ok(AtapiErrorCode {
        valid: (response[0] >> 7) & 1 != 0,
        sense_key: response[2] & 0x0F,
        sense_code: response[12],
        sense_code_qualifier: response[13],
    })
}

pub fn read_capacity(controller: &Controller, port: &Port) -> Result<AtapiCapacity, AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let mut response = [0u8; READ_CAPACITY_RESPONSE_SIZE];
    let mut command = [0u8; 16];
    command[0] = ATAPI_CMD_READ_CAPACITY;

    send_packet_data_in(
        controller,
        port,
        &command,
        READ_CAPACITY_RESPONSE_SIZE as u16,
        &mut response,
    )?;

    let sector_count = u32::from_be_bytes([response[0], response[1], response[2], response[3]]);
    let block_size = u32::from_be_bytes([response[4], response[5], response[6], response[7]]);

    Ok(AtapiCapacity {
        sector_count,
        block_size,
    })
}

pub fn media_status(controller: &Controller, port: &Port) -> Result<MediaStatus, AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let mut ready_command = [0u8; 16];
    ready_command[0] = ATAPI_CMD_READY;
    let _ = send_packet_no_data(controller, port, &ready_command);

    let sense = request_sense(controller, port)?;
    let is_ready = sense.sense_key != SCSI_SENSEKEY_NOT_READY;
    let is_loading = sense.sense_code == SCSI_ASC_NOT_READY
        && sense.sense_code_qualifier == SCSI_ASCQ_NR_BECOMING_READY;

    if !is_ready && !is_loading {
        Ok(MediaStatus::Offline)
    } else if !is_ready && is_loading {
        Ok(MediaStatus::Loading)
    } else {
        Ok(MediaStatus::Online)
    }
}

pub fn eject(controller: &Controller, port: &Port) -> Result<(), AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let mut command = [0u8; 16];
    command[0] = ATAPI_CMD_START_STOP;
    command[4] = 1 << 1;

    send_packet_no_data(controller, port, &command)
}

pub fn load(controller: &Controller, port: &Port) -> Result<(), AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    let mut command = [0u8; 16];
    command[0] = ATAPI_CMD_START_STOP;
    command[4] = 0b11;

    send_packet_no_data(controller, port, &command)
}

pub fn read_sectors(
    controller: &Controller,
    port: &Port,
    lba: u64,
    buffer: &mut [u8],
) -> Result<(), AhciError> {
    if !port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    if media_status(controller, port)? != MediaStatus::Online {
        return Err(AhciError::NoMedium);
    }

    if buffer.is_empty() || !buffer.len().is_multiple_of(ATAPI_BLOCK_SIZE) {
        return Err(AhciError::InvalidBuffer);
    }

    if lba > u32::MAX as u64 {
        return Err(AhciError::InvalidLba);
    }

    let sector_count = buffer.len() / ATAPI_BLOCK_SIZE;
    if sector_count > u16::MAX as usize {
        return Err(AhciError::InvalidSectorCount);
    }

    let mut command = [0u8; 16];
    command[0] = ATAPI_CMD_READ;
    command[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
    command[7..9].copy_from_slice(&(sector_count as u16).to_be_bytes());

    send_packet_data_in(controller, port, &command, ATAPI_BLOCK_SIZE as u16, buffer)
}

fn send_packet_no_data(
    controller: &Controller,
    port: &Port,
    command: &[u8; 16],
) -> Result<(), AhciError> {
    let mmio = controller.mmio();
    let mut state = port.lock_state();
    let slot = free_command_slot(mmio, port.index(), controller.command_slots())? as usize;

    {
        let (header, table) = prepare_slot(&mut state, slot);

        header.flags.set_command_fis_length(H2D_FIS_LENGTH_DWORDS);
        header.flags.set_atapi(true);
        table.acmd.copy_from_slice(command);

        let fis = prepare_h2d_fis(table);
        fis.command = ATA_CMD_PACKET;
    }

    compiler_fence(Ordering::Release);
    send_command(mmio, port.index(), slot as u8)
}

/// Transfer data from the device into host memory (_in).
fn send_packet_data_in(
    controller: &Controller,
    port: &Port,
    command: &[u8; 16],
    byte_count_limit: u16,
    buffer: &mut [u8],
) -> Result<(), AhciError> {
    if buffer.is_empty() {
        return Err(AhciError::InvalidBuffer);
    }

    let mmio = controller.mmio();
    let dma = DmaMemory::zeroed(buffer.len())?;
    let mut state = port.lock_state();
    let slot = free_command_slot(mmio, port.index(), controller.command_slots())? as usize;

    {
        let (header, table) = prepare_slot(&mut state, slot);

        header.flags.set_command_fis_length(H2D_FIS_LENGTH_DWORDS);
        header.flags.set_atapi(true);
        table.acmd.copy_from_slice(command);

        let fis = prepare_h2d_fis(table);
        fis.command = ATA_CMD_PACKET;
        fis.lba1 = byte_count_limit as u8;
        fis.lba2 = (byte_count_limit >> 8) as u8;

        fill_prdt(header, table, &dma, 0, dma.len())?;
    }

    compiler_fence(Ordering::Release);
    send_command(mmio, port.index(), slot as u8)?;
    compiler_fence(Ordering::Acquire);
    buffer.copy_from_slice(dma.as_slice());

    Ok(())
}
