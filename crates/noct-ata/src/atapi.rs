use alloc::vec;

use crate::{
    commands::{ATA_CMD_PACKET, ATAPI_CMD_READ, ATAPI_CMD_READ_CAPACITY, ATAPI_CMD_START_STOP},
    drive::AtaPhysicalDrive,
    error::{ATAIOResult, ATAResult, AtaError, AtaIoError},
    ide_400ns_delay, ide_poll, ide_select_drive,
    regs::{ATA_REG_COMMAND, ATA_REG_DATA, ATA_REG_FEATURES, ATA_REG_LBA1, ATA_REG_LBA2},
};

/// Loads the taskfile registers needed by the PACKET command.
pub(crate) fn prepare_packet(drive: &AtaPhysicalDrive, features: u8, byte_count_limit: u16) {
    ide_select_drive(drive.bus, drive.drive);

    let port = drive.pio_port();

    unsafe {
        // features is 0 for PIO, but 1 for DMA.
        port.offset(ATA_REG_FEATURES).write8(features);
        port.offset(ATA_REG_LBA1)
            .write8((byte_count_limit & 0xff) as _);
        port.offset(ATA_REG_LBA2)
            .write8(((byte_count_limit >> 8) & 0xff) as _);
    }
}

/// Just issue the PACKET command and send the packet.
pub(crate) fn issue_packet(drive: &AtaPhysicalDrive, command: &[u16]) -> ATAResult<()> {
    assert!(command.len() <= 16);

    let port = drive.pio_port();

    unsafe { port.offset(ATA_REG_COMMAND).write8(ATA_CMD_PACKET) };

    ide_400ns_delay(drive.bus.io());

    ide_poll(drive.bus.io())?;

    unsafe { port.offset(ATA_REG_DATA).write16_bulk(command) };

    Ok(())
}

pub fn send_scsi(drive: &AtaPhysicalDrive, lba: u16, command: &[u16]) -> ATAResult<()> {
    prepare_packet(drive, 0, lba);
    issue_packet(drive, command)
}

pub(crate) fn cdb_to_words(command: &[u8]) -> [u16; 6] {
    assert_eq!(command.len(), 12);

    let mut words = [0u16; 6];

    for (word, bytes) in words.iter_mut().zip(command.chunks_exact(2)) {
        *word = (bytes[0] as u16) | ((bytes[1] as u16) << 8);
    }

    words
}

pub fn send_scsi8(drive: &AtaPhysicalDrive, lba: u16, command: &[u8]) -> ATAResult<()> {
    send_scsi(drive, lba, &cdb_to_words(command))
}

/// Builds SCSI READ(12) packet.
pub(crate) fn build_read_cdb(lba: u32, count: u32) -> [u8; 12] {
    [
        ATAPI_CMD_READ,
        0,                            // Reserved or flags (usually zero)
        ((lba >> 0x18) & 0xFF) as u8, // LBA
        ((lba >> 0x10) & 0xFF) as u8,
        ((lba >> 0x08) & 0xFF) as u8,
        ((lba >> 0x00) & 0xFF) as u8,
        ((count >> 0x18) & 0xFF) as u8, // Sector count
        ((count >> 0x10) & 0xFF) as u8,
        ((count >> 0x08) & 0xFF) as u8,
        ((count >> 0x00) & 0xFF) as u8,
        0, // Reserved (usually zero)
        0, // Control (usually zero)
    ]
}

/// Receives the size of pending transfer.
pub fn receive_size_of_transfer(drive: &AtaPhysicalDrive) -> ATAResult<u16> {
    ide_poll(drive.bus.io())?;

    let port = drive.pio_port();

    let high = unsafe { port.offset(ATA_REG_LBA2).read8() } as u16;
    let low = unsafe { port.offset(ATA_REG_LBA1).read8() } as u16;

    Ok((high << 8) | low)
}

pub fn read_result(drive: &AtaPhysicalDrive, buffer: &mut [u16]) {
    unsafe { drive.pio_port().offset(ATA_REG_DATA).read16_bulk(buffer) };
}

pub fn read_medium_capacity(drive: &AtaPhysicalDrive) -> ATAResult<(usize, usize)> {
    let command: [u16; 6] = [(ATAPI_CMD_READ_CAPACITY as u16), 0, 0, 0, 0, 0];

    send_scsi(drive, 8, &command)?;

    let transfer_size = receive_size_of_transfer(drive)?;

    if transfer_size < 8 {
        return Err(AtaError::InvalidResponse);
    }

    let mut data = vec![0u16; (transfer_size / 2) as _];

    read_result(drive, &mut data);

    let word_bytes = |word: u16| [word as u8, (word >> 8) as u8];

    let max_lba = u32::from_be_bytes([
        word_bytes(data[0])[0],
        word_bytes(data[0])[1],
        word_bytes(data[1])[0],
        word_bytes(data[1])[1],
    ]);

    let block_size = u32::from_be_bytes([
        word_bytes(data[2])[0],
        word_bytes(data[2])[1],
        word_bytes(data[3])[0],
        word_bytes(data[3])[1],
    ]);

    Ok((max_lba as usize, block_size as usize))
}

pub fn read_sectors(drive: &AtaPhysicalDrive, lba: u32, buffer: &mut [u8]) -> ATAIOResult<()> {
    let blksize = drive.block_size;

    if blksize == 0 || !buffer.len().is_multiple_of(blksize) {
        return Err(AtaIoError::InvalidBuffer);
    }

    let count = buffer.len() / blksize;

    if count > u32::MAX as usize {
        return Err(AtaIoError::InvalidBuffer);
    }

    let command = build_read_cdb(lba, count as u32);

    send_scsi8(drive, blksize as _, &command).map_err(AtaIoError::ControllerError)?;

    ide_poll(drive.bus.io()).map_err(AtaIoError::ControllerError)?;

    let data_port = drive.pio_port().offset(ATA_REG_DATA);

    for i in 0..count {
        ide_poll(drive.bus.io()).map_err(AtaIoError::ControllerError)?;

        let ts = receive_size_of_transfer(drive).map_err(AtaIoError::ControllerError)? as usize;

        if ts == 0 || ts > blksize || !ts.is_multiple_of(2) {
            return Err(AtaIoError::InvalidBuffer);
        }

        let slice = &mut buffer[i * blksize..][..ts];

        let data_buf16 = unsafe {
            core::slice::from_raw_parts_mut(slice.as_mut_ptr().cast::<u16>(), slice.len() / 2)
        };

        unsafe { data_port.read16_bulk(data_buf16) };
    }

    Ok(())
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartStopOperation {
    Stop = 0b00,
    Start = 0b01,
    Eject = 0b10,
    Load = 0b11,
}

pub fn start_stop(drive: &AtaPhysicalDrive, op: StartStopOperation) -> ATAIOResult<()> {
    let mut command: [u16; 6] = [(ATAPI_CMD_START_STOP as u16), 0, 0, 0, 0, 0];

    // Byte 4:
    //   Bit 0: Start
    //   Bit 1: LoEj

    // LoEj      Start      Result
    //  0          0     Stop the Disc
    //  0          1     Start the Disc
    //  1          0     Eject Disc
    //  1          1     Close the Tray (Load the Disc)

    unsafe { command.as_mut_ptr().cast::<u8>().add(4).write(op as u8) };

    send_scsi(drive, 0, &command).map_err(AtaIoError::ControllerError)?;

    Ok(())
}
