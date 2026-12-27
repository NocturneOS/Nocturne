#![no_std]

extern crate alloc;

pub mod fis;
pub mod hba;
pub mod memory;
pub mod mmio;
pub mod protocol;
pub mod regs;

pub use protocol::{SIGNATURE_SATA, SIGNATURE_SATAPI};
