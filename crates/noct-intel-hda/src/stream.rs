use crate::regs;

// https://wiki.osdev.org/Intel_High_Definition_Audio (Create Buffer Descriptor List section)

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BdlEntry {
    pub address: u64,
    pub length: u32,
    pub flags: u32,
}

impl BdlEntry {
    pub const SIZE: usize = 16;

    /// Interrupt on completion.
    pub const FLAG_IOC: u32 = 1 << 0;

    pub const fn new(address: u64, length: u32, flags: u32) -> Self {
        Self {
            address,
            length,
            flags,
        }
    }

    pub const fn interrupt_on_completion(self) -> bool {
        (self.flags & Self::FLAG_IOC) != 0
    }
}

pub const MAX_BDL_ENTRIES: usize = 256;
pub const BDL_ALIGNMENT: usize = 1024;