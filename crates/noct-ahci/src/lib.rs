#![no_std]

extern crate alloc;

pub mod atapi;
pub mod command;
pub mod controller;
pub mod device;
pub mod diskman;
pub mod error;
pub mod fis;
pub mod hba;
pub mod info;
pub mod memory;
pub mod mmio;
pub mod port;
pub mod protocol;
pub mod regs;

pub use controller::{controller, init, is_initialized};
pub use diskman::AhciDrive;
pub use error::AhciError;
pub use info::{AtapiCapacity, DeviceInfo, MediaStatus};
pub use protocol::{SIGNATURE_SATA, SIGNATURE_SATAPI};
