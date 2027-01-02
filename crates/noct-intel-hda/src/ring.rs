use core::time::Duration;

use noct_dma::DmaMemory;
use noct_mmio::MmioRegion;

use noct_time::systemclock::get_uptime_millis as uptime_millis;

use crate::{
    error::{Error, HdaResult},
    regs::{ControllerReg, corbrp, ringsize, rirbwp},
    timed_out,
};

const RESET_TIMEOUT_MS: u128 = 100;
const RIRB_ENTRY_SIZE: usize = 8;

pub struct Corb {
    inner: DmaMemory,
    entry_count: usize,
    write_pointer: usize,
}

pub struct Rirb {
    inner: DmaMemory,
    entry_count: usize,
    read_pointer: usize,
    write_pointer: usize,
}

impl Corb {
    pub fn new(mmio: &MmioRegion) -> HdaResult<Self> {
        let inner = DmaMemory::zeroed(1024)?;
        let phys = inner.physical_address();

        mmio.write32(ControllerReg::CORBLBASE.raw(), phys as u32);
        mmio.write32(ControllerReg::CORBUBASE.raw(), (phys as u64 >> 32) as u32);

        let corbrp_reg = ControllerReg::CORBRP.raw();
        let start = uptime_millis();

        mmio.write16(corbrp_reg, corbrp::RESET);
        while (mmio.read16(corbrp_reg) & corbrp::RESET) != corbrp::RESET {
            if timed_out(start, RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        let start = uptime_millis();

        mmio.write16(corbrp_reg, 0);
        while (mmio.read16(corbrp_reg) & corbrp::RESET) != 0 {
            if timed_out(start, RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        mmio.write16(ControllerReg::CORBWP.raw(), 0);

        let entry_count = ring_buffer_entry_count(mmio.read8(ControllerReg::CORBSIZE.raw()));

        if entry_count == 0 {
            return Err(Error::InvalidRingSize);
        }

        Ok(Self {
            inner,
            entry_count,
            write_pointer: 0,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    pub fn write_pointer(&self) -> usize {
        self.write_pointer
    }

    pub fn write_verb(&mut self, verb: u32) -> usize {
        self.write_pointer = (self.write_pointer + 1) % self.entry_count;

        let offset = self.write_pointer * core::mem::size_of::<u32>();
        let ptr = unsafe { self.inner.as_mut_ptr().add(offset).cast::<u32>() };

        unsafe { ptr.write_volatile(verb.to_le()) };

        self.write_pointer
    }
}

impl Rirb {
    pub fn new(mmio: &MmioRegion) -> HdaResult<Self> {
        let inner = DmaMemory::zeroed(2048)?;
        let phys = inner.physical_address();

        mmio.write32(ControllerReg::RIRBLBASE.raw(), phys as u32);
        mmio.write32(ControllerReg::RIRBUBASE.raw(), (phys as u64 >> 32) as u32);

        mmio.write16(ControllerReg::RIRBWP.raw(), rirbwp::RESET);

        noct_sched::sleep(Duration::from_millis(50));

        let entry_count = ring_buffer_entry_count(mmio.read8(ControllerReg::RIRBSIZE.raw()));

        if entry_count == 0 {
            return Err(Error::InvalidRingSize);
        }

        let write_pointer =
            (mmio.read16(ControllerReg::RIRBWP.raw()) & rirbwp::POINTER_MASK) as usize;

        Ok(Self {
            inner,
            entry_count,
            read_pointer: 0,
            write_pointer,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    pub fn read_pointer(&self) -> usize {
        self.read_pointer
    }

    pub fn write_pointer(&self) -> usize {
        self.write_pointer
    }

    pub fn read_response(&mut self, write_pointer: usize) -> Option<u32> {
        self.write_pointer = write_pointer;

        if self.read_pointer == self.write_pointer {
            return None;
        }

        self.read_pointer = (self.read_pointer + 1) % self.entry_count;

        let offset = self.read_pointer * RIRB_ENTRY_SIZE;
        let ptr = unsafe { self.inner.as_ptr().add(offset).cast::<u32>() };

        let response = unsafe { ptr.read_volatile() };

        Some(u32::from_le(response))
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
