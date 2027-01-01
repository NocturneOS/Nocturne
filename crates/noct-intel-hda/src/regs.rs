#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControllerReg(u16);

impl ControllerReg {
    // Global capabilities and status.
    pub const GCAP: Self = Self(0x00);
    pub const VMIN: Self = Self(0x02);
    pub const VMAJ: Self = Self(0x03);
    pub const OUTPAY: Self = Self(0x04);
    pub const INPAY: Self = Self(0x06);
    pub const GCTL: Self = Self(0x08);
    pub const WAKEEN: Self = Self(0x0C);
    pub const STATESTS: Self = Self(0x0E);
    pub const GSTS: Self = Self(0x10);

    // Interrupts.
    pub const INTCTL: Self = Self(0x20);
    pub const INTSTS: Self = Self(0x24);

    // Miscellaneous.
    pub const SSYNC: Self = Self(0x34);

    // Command Output Ring Buffer (CORB).
    pub const CORBLBASE: Self = Self(0x40);
    pub const CORBUBASE: Self = Self(0x44);
    pub const CORBWP: Self = Self(0x48);
    pub const CORBRP: Self = Self(0x4A);
    pub const CORBCTL: Self = Self(0x4C);
    pub const CORBSTS: Self = Self(0x4D);
    pub const CORBSIZE: Self = Self(0x4E);

    // Response Input Ring Buffer (RIRB).
    pub const RIRBLBASE: Self = Self(0x50);
    pub const RIRBUBASE: Self = Self(0x54);
    pub const RIRBWP: Self = Self(0x58);
    pub const RINTCNT: Self = Self(0x5A);
    pub const RIRBCTL: Self = Self(0x5C);
    pub const RIRBSTS: Self = Self(0x5D);
    pub const RIRBSIZE: Self = Self(0x5E);

    // Immediate command interface.
    pub const IRS: Self = Self(0x68);

    // DMA position buffer.
    pub const DPLBASE: Self = Self(0x70);
    pub const DPUBASE: Self = Self(0x74);

    pub const fn raw(self) -> usize {
        self.0 as usize
    }
}

pub mod gcap {
    pub const INPUT_STREAMS_SHIFT: u16 = 8;
    pub const INPUT_STREAMS_MASK: u16 = 0b1111 << INPUT_STREAMS_SHIFT;
    pub const OUTPUT_STREAMS_SHIFT: u16 = 12;
    pub const OUTPUT_STREAMS_MASK: u16 = 0b1111 << OUTPUT_STREAMS_SHIFT;
}

pub mod gctl {
    pub const RESET: u32 = 1 << 0;
    pub const FLUSH_CONTROL: u32 = 1 << 1;
    pub const UNSOLICITED_RESPONSE_ENABLE: u32 = 1 << 8;
}

pub mod gsts {
    pub const FLUSH_STATUS: u32 = 1 << 1;
}

pub mod statests {
    pub const CODEC_MASK: u16 = 0x7FFF;
}

pub mod int {
    pub const GLOBAL_ENABLE: u32 = 1 << 31;
    pub const CONTROLLER_ENABLE: u32 = 1 << 30;
    pub const STREAM_MASK: u32 = 0x3FFF_FFFF;
}

pub mod corbctl {
    pub const CMEIE: u8 = 1 << 0;
    pub const RUN: u8 = 1 << 1;
}

pub mod corbsts {
    pub const CMEI: u8 = 1 << 0;
}

pub mod corbrp {
    pub const RESET: u16 = 1 << 15;
    pub const POINTER_MASK: u16 = 0x00FF;
}

pub mod rirbwp {
    pub const RESET: u16 = 1 << 15;
    pub const POINTER_MASK: u16 = 0x00FF;
}

pub mod rirbctl {
    pub const IRQ_ENABLE: u8 = 1 << 0;
    pub const DMA_ENABLE: u8 = 1 << 1;
    pub const OVERRUN_ENABLE: u8 = 1 << 2;
}
pub mod rirbsts {
    pub const IRQ: u8 = 1 << 0;
    pub const OVERRUN: u8 = 1 << 2;
    pub const MASK: u8 = IRQ | OVERRUN;
}

pub mod ringsize {
    pub const CAP_2_ENTRIES: u8 = 1 << 4;
    pub const CAP_16_ENTRIES: u8 = 1 << 5;
    pub const CAP_256_ENTRIES: u8 = 1 << 6;

    pub const SELECT_MASK: u8 = 0x03;
    pub const SELECT_2_ENTRIES: u8 = 0;
    pub const SELECT_16_ENTRIES: u8 = 1;
    pub const SELECT_256_ENTRIES: u8 = 2;
}

pub const STREAM_DESCRIPTOR_BASE: usize = 0x80;
pub const STREAM_DESCRIPTOR_STRIDE: usize = 0x20;

pub const INPUT_STREAM_BASE_INDEX: usize = 0;
pub const OUTPUT_STREAM_BASE_INDEX: usize = 4;
pub const INPUT_STREAM_COUNT: usize = 4;
pub const OUTPUT_STREAM_COUNT: usize = 4;

