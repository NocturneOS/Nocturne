pub const MAX_CODECS: usize = 16;

// Nodes per one codec.
pub const MAX_NODES: usize = 256;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionGroupType {
    Audio = 0x01,
    Modem = 0x02,
}

impl FunctionGroupType {
    pub const MASK: u8 = 0x7F;

    pub fn from_raw(raw: u32) -> Option<Self> {
        match (raw as u8) & Self::MASK {
            0x01 => Some(Self::Audio),
            0x02 => Some(Self::Modem),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn is_audio(self) -> bool {
        self as u8 == Self::Audio as u8
    }
}

