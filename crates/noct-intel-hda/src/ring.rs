use core::time::Duration;

use noct_dma::{DmaError, DmaMemory};
use noct_mmio::MmioRegion;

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

        mmio.write32(0x40, phys as u32);
        mmio.write32(0x44, (phys as u64 >> 32) as u32);

        mmio.write16(0x4A, 1 << 15);
        while (mmio.read16(0x4A) & (1 << 15)) != (1 << 15) {
            core::hint::spin_loop();
        }

        mmio.write16(0x4A, 0);
        while (mmio.read16(0x4A) & (1 << 15)) != 0 {
            core::hint::spin_loop();
        }

        mmio.write16(0x48, 0);

        Ok(Self {
            inner,
            entry_count: ring_buffer_entry_count(mmio.read8(0x4E)) as _,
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

        mmio.write32(0x50, phys as u32);
        mmio.write32(0x54, (phys as u64 >> 32) as u32);

        mmio.write16(0x58, 1 << 15);

        noct_sched::sleep(Duration::from_millis(50));

        Ok(Self {
            inner,
            entry_count: ring_buffer_entry_count(mmio.read8(0x5E)) as _,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }
}

fn ring_buffer_entry_count(value: u8) -> usize {
    if (value & 0x40) == 0x40 {
        256
    } else if (value & 0x20) == 0x20 {
        16
    } else if (value & 0x10) == 0x10 {
        2
    } else {
        0
    }
}
