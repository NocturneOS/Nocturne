//! Frame Information Structure (FIS) definitions.

use core::mem::{offset_of, size_of};

/// FIS type tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct FisType(u8);

impl FisType {
    pub const REG_HOST_TO_DEVICE: Self = Self(0x27);
    pub const REG_DEVICE_TO_HOST: Self = Self(0x34);
    pub const DMA_ACTIVATE: Self = Self(0x39);
    pub const DMA_SETUP: Self = Self(0x41);
    pub const DATA: Self = Self(0x46);
    pub const BIST: Self = Self(0x58);
    pub const PIO_SETUP: Self = Self(0x5F);
    pub const DEV_BITS: Self = Self(0xA1);

    pub const fn from_raw(value: u8) -> Self {
        Self(value)
    }

    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Register FIS, host to device.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisRegH2D {
    pub fis_type: FisType,
    /// PM port in bits 0-3, command flag in bit 7.
    pub flags: u8,
    pub command: u8,
    pub feature_low: u8,

    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,

    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub feature_high: u8,

    pub count_low: u8,
    pub count_high: u8,
    pub icc: u8,
    pub control: u8,

    pub reserved: [u8; 4],
}

impl FisRegH2D {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }

    pub const fn is_command(&self) -> bool {
        self.flags & (1 << 7) != 0
    }

    pub fn set_command(&mut self, command: bool) {
        set_bit(&mut self.flags, 7, command);
    }
}

/// Register FIS, device to host.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisRegD2H {
    pub fis_type: FisType,
    /// PM port in bits 0-3, interrupt flag in bit 6.
    pub flags: u8,
    pub status: u8,
    pub error: u8,

    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,

    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub reserved_0: u8,

    pub count_low: u8,
    pub count_high: u8,
    pub reserved_1: [u8; 2],

    pub reserved_2: [u8; 4],
}

impl FisRegD2H {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }

    pub const fn interrupt(&self) -> bool {
        self.flags & (1 << 6) != 0
    }

    pub fn set_interrupt(&mut self, interrupt: bool) {
        set_bit(&mut self.flags, 6, interrupt);
    }
}

/// Data FIS header with the first payload DWORD.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisData {
    pub fis_type: FisType,
    /// PM port in bits 0-3.
    pub flags: u8,
    pub reserved: [u8; 2],
    pub data: [u32; 1],
}

impl FisData {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }
}

/// DMA setup FIS.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisDmaSetup {
    pub fis_type: FisType,
    /// PM port in bits 0-3, `d` in bit 5, `i` in bit 6, `a` in bit 7.
    pub flags: u8,
    pub reserved_0: [u8; 2],

    pub dma_buffer_id_low: u32,
    pub dma_buffer_id_high: u32,
    pub reserved_1: u32,

    pub dma_buffer_offset: u32,
    pub transfer_count: u32,
    pub reserved_2: u32,
}

impl FisDmaSetup {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }

    /// Data transfer direction: `true` means device to host.
    pub const fn data_transfer_direction(&self) -> bool {
        self.flags & (1 << 5) != 0
    }

    pub fn set_data_transfer_direction(&mut self, device_to_host: bool) {
        set_bit(&mut self.flags, 5, device_to_host);
    }

    pub const fn interrupt(&self) -> bool {
        self.flags & (1 << 6) != 0
    }

    pub fn set_interrupt(&mut self, interrupt: bool) {
        set_bit(&mut self.flags, 6, interrupt);
    }

    pub const fn auto_activate(&self) -> bool {
        self.flags & (1 << 7) != 0
    }

    pub fn set_auto_activate(&mut self, auto_activate: bool) {
        set_bit(&mut self.flags, 7, auto_activate);
    }
}

/// PIO setup FIS.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisPioSetup {
    pub fis_type: FisType,
    /// PM port in bits 0-3, `d` in bit 5, `i` in bit 6.
    pub flags: u8,
    pub status: u8,
    pub error: u8,

    pub lba0: u8,
    pub lba1: u8,
    pub lba2: u8,
    pub device: u8,

    pub lba3: u8,
    pub lba4: u8,
    pub lba5: u8,
    pub reserved_0: u8,

    pub count_low: u8,
    pub count_high: u8,
    pub reserved_1: u8,
    pub e_status: u8,

    pub transfer_count: u16,
    pub reserved_2: [u8; 2],
}

impl FisPioSetup {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }

    /// Data transfer direction: `true` means device to host.
    pub const fn data_transfer_direction(&self) -> bool {
        self.flags & (1 << 5) != 0
    }

    pub fn set_data_transfer_direction(&mut self, device_to_host: bool) {
        set_bit(&mut self.flags, 5, device_to_host);
    }

    pub const fn interrupt(&self) -> bool {
        self.flags & (1 << 6) != 0
    }

    pub fn set_interrupt(&mut self, interrupt: bool) {
        set_bit(&mut self.flags, 6, interrupt);
    }
}

/// Set Device Bits FIS.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisDevBits {
    pub fis_type: FisType,
    /// PM port in bits 0-3, `i` in bit 6, `n` in bit 7.
    pub flags: u8,
    /// Status low bits in bits 0-2, status high bits in bits 4-6.
    pub status: u8,
    pub error: u8,
    pub protocol: u32,
}

impl FisDevBits {
    pub const fn pm_port(&self) -> u8 {
        self.flags & 0x0F
    }

    pub fn set_pm_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.flags = (self.flags & !0x0F) | (port & 0x0F);
    }

    pub const fn interrupt(&self) -> bool {
        self.flags & (1 << 6) != 0
    }

    pub fn set_interrupt(&mut self, interrupt: bool) {
        set_bit(&mut self.flags, 6, interrupt);
    }

    pub const fn notification(&self) -> bool {
        self.flags & (1 << 7) != 0
    }

    pub fn set_notification(&mut self, notification: bool) {
        set_bit(&mut self.flags, 7, notification);
    }

    pub const fn status_low(&self) -> u8 {
        self.status & 0x07
    }

    pub fn set_status_low(&mut self, status: u8) {
        debug_assert!(status <= 0x07);
        self.status = (self.status & !0x07) | (status & 0x07);
    }

    pub const fn status_high(&self) -> u8 {
        (self.status >> 4) & 0x07
    }

    pub fn set_status_high(&mut self, status: u8) {
        debug_assert!(status <= 0x07);
        self.status = (self.status & !0x70) | ((status & 0x07) << 4);
    }
}

fn set_bit(byte: &mut u8, bit: u8, value: bool) {
    let mask = 1 << bit;

    if value {
        *byte |= mask;
    } else {
        *byte &= !mask;
    }
}

const _: () = {
    assert!(size_of::<FisType>() == 1);

    assert!(size_of::<FisRegH2D>() == 20);
    assert!(offset_of!(FisRegH2D, lba0) == 4);
    assert!(offset_of!(FisRegH2D, lba3) == 8);
    assert!(offset_of!(FisRegH2D, count_low) == 12);
    assert!(offset_of!(FisRegH2D, reserved) == 16);

    assert!(size_of::<FisRegD2H>() == 20);
    assert!(offset_of!(FisRegD2H, lba0) == 4);
    assert!(offset_of!(FisRegD2H, lba3) == 8);
    assert!(offset_of!(FisRegD2H, count_low) == 12);
    assert!(offset_of!(FisRegD2H, reserved_2) == 16);

    assert!(size_of::<FisData>() == 8);
    assert!(offset_of!(FisData, data) == 4);

    assert!(size_of::<FisDmaSetup>() == 28);
    assert!(offset_of!(FisDmaSetup, dma_buffer_id_low) == 4);
    assert!(offset_of!(FisDmaSetup, dma_buffer_offset) == 16);
    assert!(offset_of!(FisDmaSetup, transfer_count) == 20);

    assert!(size_of::<FisPioSetup>() == 20);
    assert!(offset_of!(FisPioSetup, lba0) == 4);
    assert!(offset_of!(FisPioSetup, lba3) == 8);
    assert!(offset_of!(FisPioSetup, count_low) == 12);
    assert!(offset_of!(FisPioSetup, transfer_count) == 16);

    assert!(size_of::<FisDevBits>() == 8);
    assert!(offset_of!(FisDevBits, protocol) == 4);
};
