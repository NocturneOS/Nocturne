use core::time::Duration;

use noct_dma::{DmaError, DmaMemory};
use noct_mmio::MmioRegion;

use crate::regs::{ControllerReg, corbrp, ringsize, rirbwp};

pub struct Corb {
    inner: DmaMemory,
    entry_count: usize,
}

pub struct Rirb {
    inner: DmaMemory,
    entry_count: usize,
}

impl Corb {
    pub fn new(mmio: &MmioRegion) -> Result<Self, DmaError> {
        let inner = DmaMemory::zeroed(1024)?;
        let phys = inner.physical_address();

        mmio.write32(ControllerReg::CORBLBASE.raw(), phys as u32);
        mmio.write32(ControllerReg::CORBUBASE.raw(), (phys as u64 >> 32) as u32);

        let corbrp_reg = ControllerReg::CORBRP.raw();
        mmio.write16(corbrp_reg, corbrp::RESET);
        while (mmio.read16(corbrp_reg) & corbrp::RESET) != corbrp::RESET {
            core::hint::spin_loop();
        }

        mmio.write16(corbrp_reg, 0);
        while (mmio.read16(corbrp_reg) & corbrp::RESET) != 0 {
            core::hint::spin_loop();
        }

        mmio.write16(ControllerReg::CORBWP.raw(), 0);

        Ok(Self {
            inner,
            entry_count: ring_buffer_entry_count(mmio.read8(ControllerReg::CORBSIZE.raw())) as _,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }
}

impl Rirb {
    pub fn new(mmio: &MmioRegion) -> Result<Self, DmaError> {
        let inner = DmaMemory::zeroed(2048)?;
        let phys = inner.physical_address();

        mmio.write32(ControllerReg::RIRBLBASE.raw(), phys as u32);
        mmio.write32(ControllerReg::RIRBUBASE.raw(), (phys as u64 >> 32) as u32);

        mmio.write16(ControllerReg::RIRBWP.raw(), rirbwp::RESET);

        noct_sched::sleep(Duration::from_millis(50));

        Ok(Self {
            inner,
            entry_count: ring_buffer_entry_count(mmio.read8(ControllerReg::RIRBSIZE.raw())) as _,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }
}

fn ring_buffer_entry_count(value: u8) -> usize {
    if (value & ringsize::CAP_256_ENTRIES) == ringsize::CAP_256_ENTRIES {
        256
    } else if (value & ringsize::CAP_16_ENTRIES) == ringsize::CAP_16_ENTRIES {
        16
    } else if (value & ringsize::CAP_2_ENTRIES) == ringsize::CAP_2_ENTRIES {
        2
    } else {
        0
    }
}
