//! DiskMan adapter for AHCI drives.

use alloc::{boxed::Box, string::String};

use noct_diskman::{
    self,
    drive::Drive,
    error::{DiskManError, DiskManResult},
    structures::{Command, DriveType, MediumStatus},
};
use noct_logger::qemu_log;

use crate::{
    atapi::{self},
    controller::Controller,
    device,
    error::AhciError,
    info::{DeviceInfo, MediaStatus as AhciMediaStatus},
    port::{Port, PortDeviceKind},
};

const DRIVER_ID: &str = "ahci";
const SATA_DISK_NAME: &str = "SATA DISK";
const SATAPI_DISK_NAME: &str = "SATA OPTICAL DRIVE";

pub struct AhciDrive {
    controller: &'static Controller,
    port: &'static Port,
    id: String,
    info: DeviceInfo,
}

impl AhciDrive {
    pub fn new(
        controller: &'static Controller,
        port: &'static Port,
        id: String,
        info: DeviceInfo,
    ) -> Self {
        Self {
            controller,
            port,
            id,
            info,
        }
    }

    fn medium_status(&self) -> DiskManResult<MediumStatus> {
        if !self.port.is_atapi() {
            return Ok(MediumStatus::Online);
        }

        let status = atapi::media_status(self.controller, self.port)
            .map_err(|_| DiskManError::ControlError)?;

        Ok(match status {
            AhciMediaStatus::Offline => MediumStatus::Offline,
            AhciMediaStatus::Loading => MediumStatus::Loading,
            AhciMediaStatus::Online => MediumStatus::Online,
        })
    }
}

impl Drive for AhciDrive {
    fn get_name(&self) -> &str {
        if self.port.is_atapi() {
            SATAPI_DISK_NAME
        } else {
            SATA_DISK_NAME
        }
    }

    fn get_id(&self) -> &str {
        &self.id
    }

    fn drive_type(&self) -> DriveType {
        if self.port.is_atapi() {
            DriveType::RemovableMedia
        } else {
            DriveType::HardDrive
        }
    }

    fn capacity(&self) -> Option<u64> {
        if !self.port.is_atapi() {
            return Some(self.info.sector_count);
        }

        match atapi::media_status(self.controller, self.port) {
            Ok(AhciMediaStatus::Online) => match atapi::read_capacity(self.controller, self.port) {
                Ok(capacity) => Some(capacity.sector_count as u64),
                Err(_) => Some(0),
            },
            _ => Some(0),
        }
    }

    fn block_size(&self) -> Option<usize> {
        Some(self.info.block_size())
    }

    fn buffer_address_alignment(&self) -> usize {
        8
    }

    fn read(&mut self, location: u64, buffer: &mut [u8]) -> DiskManResult<u64> {
        let bytes =
            device::read(self.controller, self.port, location, buffer).map_err(map_read_error)?;

        Ok(bytes as u64)
    }

    fn write(&mut self, location: u64, buffer: &[u8]) -> DiskManResult<u64> {
        let bytes =
            device::write(self.controller, self.port, location, buffer).map_err(map_write_error)?;

        Ok(bytes as u64)
    }

    fn control(
        &mut self,
        command: Command,
        _command_parameters: &[u8],
        data: &mut [u8],
    ) -> DiskManResult<()> {
        match command {
            Command::GetMediumStatus => {
                if data.len() < size_of::<u32>() {
                    return Err(DiskManError::ControlError);
                }

                let status = self.medium_status()?;
                data[..size_of::<u32>()].copy_from_slice(&(status as u32).to_le_bytes());

                Ok(())
            }
            Command::Eject => {
                if !self.port.is_atapi() {
                    return Err(DiskManError::UnsupportedOperation);
                }

                atapi::eject(self.controller, self.port).map_err(|_| DiskManError::ControlError)
            }
            Command::Load => {
                if !self.port.is_atapi() {
                    return Err(DiskManError::UnsupportedOperation);
                }

                atapi::load(self.controller, self.port).map_err(|_| DiskManError::ControlError)
            },
        }
    }
}

fn map_read_error(error: AhciError) -> DiskManError {
    match error {
        AhciError::NoMedium => DiskManError::NoMedium,
        AhciError::InvalidLba => DiskManError::LocationOutOfBounds,
        AhciError::Unsupported => DiskManError::UnsupportedOperation,
        _ => DiskManError::ReadError,
    }
}

fn map_write_error(error: AhciError) -> DiskManError {
    match error {
        AhciError::InvalidLba => DiskManError::LocationOutOfBounds,
        AhciError::Unsupported => DiskManError::UnsupportedOperation,
        _ => DiskManError::WriteError,
    }
}

pub fn register_drives(controller: &'static Controller) {
    for port in controller.ports() {
        if !matches!(port.kind(), PortDeviceKind::Sata | PortDeviceKind::Satapi) {
            continue;
        }

        let Some(info) = port.info() else {
            qemu_log!(
                "AHCI: skipping registration of unidentified port {}",
                port.index()
            );
            continue;
        };

        let id = noct_diskman::generate_new_id(DRIVER_ID);
        let log_id = id.clone();
        let name = if port.is_atapi() {
            SATAPI_DISK_NAME
        } else {
            SATA_DISK_NAME
        };

        qemu_log!("AHCI: registering {} as {}", name, log_id);

        let drive = AhciDrive::new(controller, port, id, info);

        if let Err(error) = noct_diskman::register_drive(Box::new(drive)) {
            qemu_log!(
                "AHCI: drive {} registered, but partition scan failed: {:?}",
                log_id,
                error
            );
        }
    }
}
