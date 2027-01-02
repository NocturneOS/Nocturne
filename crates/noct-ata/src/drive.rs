use alloc::string::String;
use noct_diskman::{
    error::{DiskManError, DiskManResult},
    structures::Command,
};
use noct_ioport::IOPort;
use noct_logger::qemu_log;

use crate::{
    ATABus, ATADrive,
    dma::DMA_IO_PORT,
    dma_prdt::Prdt,
    error::{ATAIOResult, AtaError, AtaIoError},
    info::ATADriveInfo,
    io::ATAIO,
};

use super::atapi::StartStopOperation;

pub struct AtaPhysicalDrive {
    pub(super) bus: ATABus,
    pub(super) drive: ATADrive,
    pub(super) is_packet: bool,
    pub(super) identity: ATADriveInfo,
    pub(super) prdt: Option<Prdt>,
    pub(super) diskman_id: Option<String>,
    pub(super) block_capacity: Option<usize>,
}

impl AtaPhysicalDrive {
    #[inline]
    pub fn info(&self) -> &ATADriveInfo {
        &self.identity
    }

    #[inline]
    pub fn pio_port(&self) -> IOPort {
        IOPort::new(self.bus.io())
    }

    pub fn dma_io_port(&self) -> Option<IOPort> {
        let offset = self.bus.dma_io_offset();

        DMA_IO_PORT.get().map(|base| IOPort::new(base + offset))
    }

    pub fn read(&mut self, lba: u64, output: &mut [u8]) -> ATAIOResult<()> {
        // qemu_log!("Reading from drive {} at LBA {} with length {} bytes", self.diskman_id.as_deref().unwrap_or("<unknown>"), lba, output.len());

        if self.is_packet {
            // ATAPI DMA is only usable when the device advertises it and the
            // bus-master controller/PRD table are available.
            if self.identity.is_dma_supported()
                && self.prdt.is_some()
                && self.dma_io_port().is_some()
            {
                return super::dma::read_atapi(self, lba, output);
            }

            return super::atapi::read_sectors(self, lba as u32, output);
        }

        if self.identity.is_dma_supported() {
            super::dma::ATADMA { drive: self }.read(lba, output)
        } else {
            super::pio::ATAPIO { drive: self }.read(lba, output)
        }
    }

    pub fn write(&mut self, lba: u64, input: &[u8]) -> ATAIOResult<()> {
        qemu_log!(
            "Writing to drive {} at LBA {} with length {} bytes",
            self.diskman_id.as_deref().unwrap_or("<unknown>"),
            lba,
            input.len()
        );

        // Direct writing to removable media devices is not supported,
        // because to write on a removable medium requires user making the TOC,
        // other calculations, performing power calibration (OPC), etc. which are not implemented yet.
        if self.is_packet || self.identity.is_removable_media_device() {
            return Err(AtaIoError::UnsupportedOperation);
        }

        if self.identity.is_dma_supported() {
            super::dma::ATADMA { drive: self }.write(lba, input)
        } else {
            super::pio::ATAPIO { drive: self }.write(lba, input)
        }
    }
}

fn conv_io(e: AtaIoError) -> DiskManError {
    match e {
        AtaIoError::InvalidBuffer => DiskManError::BufferError,
        AtaIoError::InvalidLBA => DiskManError::LocationOutOfBounds,
        AtaIoError::ControllerError(ata_error) => match ata_error {
            AtaError::TimedOut => DiskManError::TimedOut,
            AtaError::NoDrive => DiskManError::DiskNotFound,
            AtaError::ErrorSet(e) => todo!("Handle ATA controller error: {e:?}"),
        },
        AtaIoError::UnsupportedOperation => DiskManError::UnsupportedOperation,
        AtaIoError::DMAControllerNotInitialized => DiskManError::IOError,
    }
}

impl noct_diskman::drive::Drive for AtaPhysicalDrive {
    fn get_name(&self) -> &str {
        "ata"
    }

    fn get_id(&self) -> &str {
        self.diskman_id.as_deref().unwrap()
    }

    fn drive_type(&self) -> noct_diskman::structures::DriveType {
        if self.info().is_removable_media_device() {
            noct_diskman::structures::DriveType::RemovableMedia
        } else {
            noct_diskman::structures::DriveType::HardDrive
        }
    }

    fn capacity(&self) -> Option<u64> {
        if let Some(cap) = self.block_capacity {
            return Some(cap as _);
        }

        Some(self.info().max_lba())
    }

    fn block_size(&self) -> Option<usize> {
        Some(self.info().sector_size() as _)
    }

    fn buffer_address_alignment(&self) -> usize {
        8
    }

    fn read(&mut self, location: u64, buffer: &mut [u8]) -> DiskManResult<u64> {
        self.read(location, buffer)
            .map(|_| buffer.len() as _)
            .map_err(conv_io)
    }

    fn write(&mut self, location: u64, buffer: &[u8]) -> DiskManResult<u64> {
        self.write(location, buffer)
            .map(|_| buffer.len() as _)
            .map_err(conv_io)
    }

    fn control(
        &mut self,
        command: Command,
        _command_parameters: &[u8],
        _data: &mut [u8],
    ) -> DiskManResult<()> {
        match command {
            Command::Eject => {
                if !self.identity.is_removable_media_device() {
                    return Err(DiskManError::UnsupportedOperation);
                }

                super::atapi::start_stop(self, StartStopOperation::Stop)
                    .and_then(|_| super::atapi::start_stop(self, StartStopOperation::Eject))
                    .map_err(|e| match e {
                        AtaIoError::ControllerError(_) => DiskManError::IOError,
                        _ => DiskManError::UnsupportedOperation,
                    })
            }
            Command::Load => {
                if !self.identity.is_removable_media_device() {
                    return Err(DiskManError::UnsupportedOperation);
                }

                super::atapi::start_stop(self, StartStopOperation::Load).map_err(|e| match e {
                    AtaIoError::ControllerError(_) => DiskManError::IOError,
                    _ => DiskManError::UnsupportedOperation,
                })
            }
            _ => Err(DiskManError::UnsupportedOperation)
        }
    }
}
