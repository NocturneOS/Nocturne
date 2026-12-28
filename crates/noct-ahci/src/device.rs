//! Drive identification and high-level block I/O.

use crate::{
    atapi, command, controller::Controller, error::AhciError, info::DeviceInfo, port::Port,
};

pub const SATA_BLOCK_SIZE: usize = 512;
pub const ATAPI_BLOCK_SIZE: usize = 2048;
pub const MAX_SECTORS_PER_TRANSFER: usize = 64;

pub fn identify(controller: &Controller, port: &Port) -> Result<DeviceInfo, AhciError> {
    let info = command::identify(
        controller.mmio(),
        port,
        controller.command_slots(),
        port.is_atapi(),
    )?;

    port.set_info(info);

    Ok(info)
}

pub fn read(
    controller: &Controller,
    port: &Port,
    lba: u64,
    buffer: &mut [u8],
) -> Result<usize, AhciError> {
    let block_size = if port.is_atapi() {
        ATAPI_BLOCK_SIZE
    } else {
        SATA_BLOCK_SIZE
    };

    if !buffer.len().is_multiple_of(block_size) {
        return Err(AhciError::InvalidBuffer);
    }

    let mut offset = 0;

    while offset < buffer.len() {
        let remaining_sectors = (buffer.len() - offset) / block_size;
        let sector_count = remaining_sectors.min(MAX_SECTORS_PER_TRANSFER);
        let byte_count = sector_count * block_size;
        let current_lba = lba
            .checked_add((offset / block_size) as u64)
            .ok_or(AhciError::InvalidLba)?;
        let chunk = &mut buffer[offset..offset + byte_count];

        if port.is_atapi() {
            atapi::read_sectors(controller, port, current_lba, chunk)?;
        } else {
            command::read_sectors(
                controller.mmio(),
                port,
                controller.command_slots(),
                current_lba,
                chunk,
            )?;
        }

        offset += byte_count;
    }

    Ok(offset)
}

pub fn write(
    controller: &Controller,
    port: &Port,
    lba: u64,
    buffer: &[u8],
) -> Result<usize, AhciError> {
    if port.is_atapi() {
        return Err(AhciError::Unsupported);
    }

    if !buffer.len().is_multiple_of(SATA_BLOCK_SIZE) {
        return Err(AhciError::InvalidBuffer);
    }

    let mut offset = 0;

    while offset < buffer.len() {
        let remaining_sectors = (buffer.len() - offset) / SATA_BLOCK_SIZE;
        let sector_count = remaining_sectors.min(MAX_SECTORS_PER_TRANSFER);
        let byte_count = sector_count * SATA_BLOCK_SIZE;
        let current_lba = lba
            .checked_add((offset / SATA_BLOCK_SIZE) as u64)
            .ok_or(AhciError::InvalidLba)?;

        command::write_sectors(
            controller.mmio(),
            port,
            controller.command_slots(),
            current_lba,
            &buffer[offset..offset + byte_count],
        )?;

        offset += byte_count;
    }

    Ok(offset)
}
