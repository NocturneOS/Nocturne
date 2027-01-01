use core::sync::atomic::{Ordering, fence};

use noct_dma::{DmaError, DmaMemory};
use noct_logger::qemu_log;
use noct_mmio::MmioRegion;
use noct_time::systemclock::get_uptime_millis as uptime_millis;

use crate::{
    codec::StreamFormat,
    error::{Error, HdaResult},
    regs::{StreamReg, sd_ctl, sd_sts},
    timed_out,
};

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

    /// Buffer underrun policy.
    pub const FLAG_BUP: u32 = 1 << 1;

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

const BDLS_COUNT: usize = 32;
pub const AUDIO_BUFFER_SIZE: usize = 128 * 1024;
const BDL_ENTRY_SIZE: usize = AUDIO_BUFFER_SIZE / BDLS_COUNT;

const STREAM_RESET_TIMEOUT_MS: u128 = 100;
const PLAYBACK_EXTRA_TIMEOUT_MS: u128 = 1_000;
const SAMPLE_RATE: u64 = 48_000;
const BYTES_PER_FRAME: u64 = 4;

pub struct OutputStream {
    descriptor_index: usize,
    stream_id: u8,
    format: StreamFormat,
    bdl: DmaMemory,
    buffer: DmaMemory,
}

impl OutputStream {
    pub fn new(
        mmio: &MmioRegion,
        descriptor_index: usize,
        stream_id: u8,
        format: StreamFormat,
    ) -> HdaResult<Self> {
        let bdl = DmaMemory::zeroed(MAX_BDL_ENTRIES * BdlEntry::SIZE)?;
        let buffer = DmaMemory::zeroed(AUDIO_BUFFER_SIZE)?;

        let stream = Self {
            descriptor_index,
            stream_id,
            format,
            bdl,
            buffer,
        };

        // ...

        stream.fill_bdls(BDLS_COUNT - 1)?;
        stream.reset(mmio)?;

        Ok(stream)
    }

    fn reset(&self, mmio: &MmioRegion) -> HdaResult<()> {
        let ctl = StreamReg::CTL.offset(self.descriptor_index);
        let start = uptime_millis();

        mmio.write32(ctl, sd_ctl::STREAM_RESET);

        while (mmio.read32(ctl) & sd_ctl::STREAM_RESET) == 0 {
            if timed_out(start, STREAM_RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        let start = uptime_millis();

        mmio.write32(ctl, 0);

        while (mmio.read32(ctl) & sd_ctl::STREAM_RESET) != 0 {
            if timed_out(start, STREAM_RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        Ok(())
    }

    fn clear_status(&self, mmio: &MmioRegion) {
        mmio.write8(
            StreamReg::STS.offset(self.descriptor_index),
            sd_sts::INT_MASK,
        );
    }

    fn fill_bdls(&self, last: usize) -> HdaResult<()> {
        for index in 0..BDLS_COUNT {
            let address = self
                .buffer
                .physical_at(index * BDL_ENTRY_SIZE)
                .ok_or(Error::DmaError(DmaError::OutOfBounds))? as u64;

            let flags = if index == last {
                BdlEntry::FLAG_IOC | BdlEntry::FLAG_BUP
            } else {
                0
            };

            self.write_bdl_entry(
                index,
                BdlEntry::new(address, BDL_ENTRY_SIZE as u32, flags),
            );
        }

        Ok(())
    }

    fn write_bdl_entry(&self, index: usize, entry: BdlEntry) {
        let offset = index * BdlEntry::SIZE;
        let ptr = unsafe { self.bdl.as_ptr().add(offset).cast::<BdlEntry>() as *mut BdlEntry };

        unsafe { ptr.write_volatile(entry) };
    }
    }
