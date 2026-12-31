#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HdaControllerReg(u32);

impl HdaControllerReg {
    pub const GCAP: Self = Self(0x00);
    pub const SSYNC: Self = Self(0x34);
    pub const DMA_LOW_POSITION_ADDR: Self = Self(0x70);
    pub const DMA_HIGH_POSITION_ADDR: Self = Self(0x74);

    pub fn raw(&self) -> usize {
        self.0 as _
    }
}