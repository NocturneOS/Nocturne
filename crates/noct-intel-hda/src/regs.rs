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

/// GCTL (Global Control) bits.
pub mod gctl {
    pub const RESET: u32 = 1 << 0;
    pub const FLUSH_CONTROL: u32 = 1 << 1;
    pub const UNSOLICITED_RESPONSE_ENABLE: u32 = 1 << 8;
}

/// GSTS (Global Status) bits.
pub mod gsts {
    pub const FLUSH_STATUS: u32 = 1 << 1;
}

/// STATESTS (State Change Status) fields.
pub mod statests {
    pub const CODEC_MASK: u16 = 0x7FFF;
}

/// INTCTL (Interrupt Control) and INTSTS (Interrupt Status) bits.
pub mod int {
    pub const GLOBAL_ENABLE: u32 = 1 << 31;
    pub const CONTROLLER_ENABLE: u32 = 1 << 30;
    pub const STREAM_MASK: u32 = 0x3FFF_FFFF;
}

/// CORBCTL (CORB Control) bits.
pub mod corbctl {
    pub const CMEIE: u8 = 1 << 0;
    pub const RUN: u8 = 1 << 1;
}

/// CORBSTS (CORB Status) bits.
pub mod corbsts {
    pub const CMEI: u8 = 1 << 0;
}

/// CORBRP (CORB Read Pointer) bits.
pub mod corbrp {
    pub const RESET: u16 = 1 << 15;
    pub const POINTER_MASK: u16 = 0x00FF;
}

/// RIRBWP (RIRB Write Pointer) bits.
pub mod rirbwp {
    pub const RESET: u16 = 1 << 15;
    pub const POINTER_MASK: u16 = 0x00FF;
}

/// RIRBCTL (RIRB Control) bits.
pub mod rirbctl {
    pub const IRQ_ENABLE: u8 = 1 << 0;
    pub const DMA_ENABLE: u8 = 1 << 1;
    pub const OVERRUN_ENABLE: u8 = 1 << 2;
}

/// RIRBSTS (RIRB Status) bits.
pub mod rirbsts {
    pub const IRQ: u8 = 1 << 0;
    pub const OVERRUN: u8 = 1 << 2;
    pub const MASK: u8 = IRQ | OVERRUN;
}

/// CORBSIZE / RIRBSIZE capability and selection bits.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamReg(u16);

impl StreamReg {
    pub const CTL: Self = Self(0x00);
    pub const CTL_3B: Self = Self(0x02);
    pub const STS: Self = Self(0x03);
    pub const LPIB: Self = Self(0x04);
    pub const CBL: Self = Self(0x08);
    pub const LVI: Self = Self(0x0C);
    pub const FIFOW: Self = Self(0x0E);
    pub const FIFOSIZE: Self = Self(0x10);
    pub const FORMAT: Self = Self(0x12);
    pub const FIFOL: Self = Self(0x14);
    pub const BDLPL: Self = Self(0x18);
    pub const BDLPU: Self = Self(0x1C);

    pub const fn raw(self) -> usize {
        self.0 as usize
    }

    pub const fn offset(self, stream_index: usize) -> usize {
        STREAM_DESCRIPTOR_BASE + stream_index * STREAM_DESCRIPTOR_STRIDE + self.raw()
    }
}

pub mod sd_ctl {
    pub const STREAM_RESET: u32 = 0x01;
    pub const DMA_START: u32 = 0x02;
    pub const IOCE: u32 = 1 << 2;
    pub const STRIPE_SHIFT: u32 = 16;
    pub const STRIPE_MASK: u32 = 0x3 << STRIPE_SHIFT;
    pub const TRAFFIC_PRIORITY: u32 = 1 << 18;
    pub const DIRECTION: u32 = 1 << 19;
    pub const STREAM_TAG_SHIFT: u32 = 20;
    pub const STREAM_TAG_MASK: u32 = 0xF << STREAM_TAG_SHIFT;
}

pub mod sd_sts {
    pub const DESC_ERR: u8 = 0x10;
    pub const FIFO_ERR: u8 = 0x08;
    pub const COMPLETE: u8 = 0x04;
    pub const INT_MASK: u8 = DESC_ERR | FIFO_ERR | COMPLETE;
    pub const FIFO_READY: u8 = 0x20;
}
