#![no_std]

pub mod fis;
pub mod regs;

pub const SIGNATURE_SATAPI: u32 = 0xEB140101;
pub const SIGNATURE_SATA: u32 = 0x00000101;

