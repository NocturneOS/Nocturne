use core::mem::{align_of, offset_of, size_of};

use crate::fis::{FisDevBits, FisDmaSetup, FisPioSetup, FisRegD2H};

pub const COMMAND_LIST_ENTRY_COUNT: usize = 32;
pub const COMMAND_TABLE_PRDT_ENTRY_COUNT: usize = 8;

pub const COMMAND_LIST_ALIGNMENT: usize = 1024;
pub const FIS_AREA_ALIGNMENT: usize = 256;
pub const COMMAND_TABLE_ALIGNMENT: usize = 128;

/// Largest byte count representable by a single PRDT entry (4 MiB).
pub const PRDT_MAX_BYTE_COUNT: u32 = 4 * 1024 * 1024;

/// First byte of the command header: command FIS length and command flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct CommandHeaderFlags(u8);

impl CommandHeaderFlags {
    const CFL_MASK: u8 = 0x1F;

    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Command FIS length in DWORDs.
    pub const fn command_fis_length(self) -> u8 {
        self.0 & Self::CFL_MASK
    }

    pub fn set_command_fis_length(&mut self, dwords: u8) {
        debug_assert!(dwords <= 16);
        self.0 = (self.0 & !Self::CFL_MASK) | (dwords & Self::CFL_MASK);
    }

    pub const fn is_atapi(self) -> bool {
        self.0 & (1 << 5) != 0
    }

    pub fn set_atapi(&mut self, atapi: bool) {
        set_bit_u8(&mut self.0, 5, atapi);
    }

    pub const fn is_write(self) -> bool {
        self.0 & (1 << 6) != 0
    }

    pub fn set_write(&mut self, write: bool) {
        set_bit_u8(&mut self.0, 6, write);
    }

    pub const fn is_prefetchable(self) -> bool {
        self.0 & (1 << 7) != 0
    }

    pub fn set_prefetchable(&mut self, prefetchable: bool) {
        set_bit_u8(&mut self.0, 7, prefetchable);
    }
}

/// Second byte of the command header: reset/BIST/clear-busy and PMP fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct CommandHeaderAttributes(u8);

impl CommandHeaderAttributes {
    const PMP_MASK: u8 = 0x0F;

    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u8 {
        self.0
    }

    pub const fn reset(self) -> bool {
        self.0 & (1 << 0) != 0
    }

    pub fn set_reset(&mut self, reset: bool) {
        set_bit_u8(&mut self.0, 0, reset);
    }

    pub const fn bist(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    pub fn set_bist(&mut self, bist: bool) {
        set_bit_u8(&mut self.0, 1, bist);
    }

    pub const fn clear_busy_upon_ok(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    pub fn set_clear_busy_upon_ok(&mut self, clear_busy: bool) {
        set_bit_u8(&mut self.0, 2, clear_busy);
    }

    pub const fn port_multiplier_port(self) -> u8 {
        self.0 >> 4
    }

    pub fn set_port_multiplier_port(&mut self, port: u8) {
        debug_assert!(port <= 0x0F);
        self.0 = (self.0 & !(Self::PMP_MASK << 4)) | ((port & Self::PMP_MASK) << 4);
    }
}

/// Command list entry.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct CommandHeader {
    pub flags: CommandHeaderFlags,
    pub attributes: CommandHeaderAttributes,
    /// Number of PRDT entries in the command table.
    pub prdtl: u16,
    /// PRDT byte count transferred. Updated by the controller.
    pub prdbc: u32,
    pub ctba: u32,
    pub ctbau: u32,
    pub reserved: [u32; 4],
}

impl CommandHeader {
    pub const fn command_table_base(self) -> u64 {
        (self.ctba as u64) | ((self.ctbau as u64) << 32)
    }

    pub fn set_command_table_base(&mut self, address: u64) {
        self.ctba = address as u32;
        self.ctbau = (address >> 32) as u32;
    }
}

/// Physical Region Descriptor Table entry byte count and interrupt flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct PrdtEntryData(u32);

impl PrdtEntryData {
    const BYTE_COUNT_MASK: u32 = 0x003F_FFFF;
    const INTERRUPT_BIT: u32 = 1 << 31;

    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Number of bytes described by this entry.
    pub const fn byte_count(self) -> u32 {
        (self.0 & Self::BYTE_COUNT_MASK) + 1
    }

    /// Sets the number of bytes described by this entry.
    ///
    /// The hardware stores the byte count minus one in a 22-bit field.
    pub fn set_byte_count(&mut self, byte_count: u32) {
        assert!((1..=PRDT_MAX_BYTE_COUNT).contains(&byte_count));

        self.0 = (self.0 & !Self::BYTE_COUNT_MASK) | ((byte_count - 1) & Self::BYTE_COUNT_MASK);
    }

    pub const fn interrupt_on_completion(self) -> bool {
        self.0 & Self::INTERRUPT_BIT != 0
    }

    pub fn set_interrupt_on_completion(&mut self, interrupt: bool) {
        set_bit_u32(&mut self.0, 31, interrupt);
    }
}

/// Physical Region Descriptor Table entry.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct PrdtEntry {
    pub dba: u32,
    pub dbau: u32,
    pub reserved: u32,
    pub dbc: PrdtEntryData,
}

impl PrdtEntry {
    pub const fn buffer_address(self) -> u64 {
        (self.dba as u64) | ((self.dbau as u64) << 32)
    }

    pub fn set_buffer_address(&mut self, address: u64) {
        self.dba = address as u32;
        self.dbau = (address >> 32) as u32;
    }
}

/// Command table, containing the command FIS, optional ATAPI command and PRDT.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CommandTable {
    pub cfis: [u8; 64],
    pub acmd: [u8; 16],
    pub reserved: [u8; 48],
    pub prdt_entry: [PrdtEntry; COMMAND_TABLE_PRDT_ENTRY_COUNT],
}

/// FIS receive area.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FisReceiveArea {
    pub dma_setup: FisDmaSetup,
    pub dma_setup_reserved: [u8; 4],

    pub pio_setup: FisPioSetup,
    pub pio_setup_reserved: [u8; 12],

    pub reg_d2h: FisRegD2H,
    pub reg_d2h_reserved: [u8; 4],

    pub dev_bits: FisDevBits,
    pub ufis: [u8; 64],
    pub reserved: [u8; 0x100 - 0xA0],
}

/// Per-port DMA memory layout.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct PortMemory {
    pub command_list: [CommandHeader; COMMAND_LIST_ENTRY_COUNT],
    pub fis_receive_area: FisReceiveArea,
    pub command_tables: [CommandTable; COMMAND_LIST_ENTRY_COUNT],
}

fn set_bit_u8(value: &mut u8, bit: u8, set: bool) {
    let mask = 1 << bit;

    if set {
        *value |= mask;
    } else {
        *value &= !mask;
    }
}

fn set_bit_u32(value: &mut u32, bit: u8, set: bool) {
    let mask = 1 << bit;

    if set {
        *value |= mask;
    } else {
        *value &= !mask;
    }
}

const _: () = {
    assert!(size_of::<CommandHeaderFlags>() == 1);
    assert!(size_of::<CommandHeaderAttributes>() == 1);

    assert!(size_of::<CommandHeader>() == 32);
    assert!(offset_of!(CommandHeader, prdtl) == 2);
    assert!(offset_of!(CommandHeader, prdbc) == 4);
    assert!(offset_of!(CommandHeader, ctba) == 8);
    assert!(offset_of!(CommandHeader, ctbau) == 12);
    assert!(offset_of!(CommandHeader, reserved) == 16);

    assert!(size_of::<PrdtEntryData>() == 4);
    assert!(size_of::<PrdtEntry>() == 16);
    assert!(offset_of!(PrdtEntry, dba) == 0);
    assert!(offset_of!(PrdtEntry, dbau) == 4);
    assert!(offset_of!(PrdtEntry, reserved) == 8);
    assert!(offset_of!(PrdtEntry, dbc) == 12);

    assert!(size_of::<CommandTable>() == 256);
    assert!(offset_of!(CommandTable, cfis) == 0);
    assert!(offset_of!(CommandTable, acmd) == 64);
    assert!(offset_of!(CommandTable, reserved) == 80);
    assert!(offset_of!(CommandTable, prdt_entry) == 128);

    assert!(size_of::<FisReceiveArea>() == 256);
    assert!(offset_of!(FisReceiveArea, dma_setup) == 0x00);
    assert!(offset_of!(FisReceiveArea, pio_setup) == 0x20);
    assert!(offset_of!(FisReceiveArea, reg_d2h) == 0x40);
    assert!(offset_of!(FisReceiveArea, dev_bits) == 0x58);
    assert!(offset_of!(FisReceiveArea, ufis) == 0x60);
    assert!(offset_of!(FisReceiveArea, reserved) == 0xA0);

    assert!(size_of::<PortMemory>() == 1024 + 256 + (32 * 256));
    assert!(offset_of!(PortMemory, command_list) == 0);
    assert!(offset_of!(PortMemory, fis_receive_area) == 1024);
    assert!(offset_of!(PortMemory, command_tables) == 1280);

    assert!(
        COMMAND_LIST_ALIGNMENT
            .is_multiple_of(align_of::<[CommandHeader; COMMAND_LIST_ENTRY_COUNT]>())
    );
    assert!(FIS_AREA_ALIGNMENT.is_multiple_of(align_of::<FisReceiveArea>()));
    assert!(COMMAND_TABLE_ALIGNMENT.is_multiple_of(align_of::<CommandTable>()));
    assert!(COMMAND_LIST_ALIGNMENT.is_multiple_of(FIS_AREA_ALIGNMENT));
    assert!(FIS_AREA_ALIGNMENT.is_multiple_of(COMMAND_TABLE_ALIGNMENT));
};
