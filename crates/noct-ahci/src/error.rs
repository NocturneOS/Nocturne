//! AHCI driver errors.

use noct_mmio::MmioError;

use crate::memory::DmaError;

// TODO: Use `thiserror`?

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AhciError {
    ControllerNotFound,
    MissingBar(u8),
    BarIsNotMemory(u8),
    Mmio(MmioError),
    Dma(DmaError),
    PortHung,
    NoFreeCommandSlot,
    CommandTimeout,
    TaskFileError(u32),
    Unsupported,
    InvalidBuffer,
    InvalidSectorCount,
    InvalidLba,
    NoMedium,
}

impl From<MmioError> for AhciError {
    fn from(value: MmioError) -> Self {
        Self::Mmio(value)
    }
}

impl From<DmaError> for AhciError {
    fn from(value: DmaError) -> Self {
        Self::Dma(value)
    }
}
