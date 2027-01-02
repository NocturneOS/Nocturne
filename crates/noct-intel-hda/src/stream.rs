use core::sync::atomic::{AtomicBool, AtomicU8, Ordering, fence};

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
const BYTES_PER_FRAME: u64 = 4;

pub struct StreamCompletion {
    complete: AtomicBool,
    status: AtomicU8,
}

impl StreamCompletion {
    pub const fn new() -> Self {
        Self {
            complete: AtomicBool::new(false),
            status: AtomicU8::new(0),
        }
    }

    pub fn clear(&self) {
        self.complete.store(false, Ordering::Release);
        self.status.store(0, Ordering::Relaxed);
    }

    pub fn complete(&self, status: u8) {
        self.status.store(status, Ordering::Relaxed);
        self.complete.store(true, Ordering::Release);
    }

    fn wait(&self, active_len: usize, sample_rate: u32) -> HdaResult<()> {
        let expected_ms = (active_len as u64).saturating_mul(1000)
            / (sample_rate.max(1) as u64 * BYTES_PER_FRAME);
        let timeout_ms = expected_ms as u128 + PLAYBACK_EXTRA_TIMEOUT_MS;
        let start = uptime_millis();

        while !self.complete.load(Ordering::Acquire) {
            if timed_out(start, timeout_ms) {
                qemu_log!("HDA: playback timed out");
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        let status = self.status.load(Ordering::Acquire);

        if (status & (sd_sts::DESC_ERR | sd_sts::FIFO_ERR)) != 0 {
            qemu_log!("HDA: stream error status {status:#x}");
            return Err(Error::StreamError(status));
        }

        if (status & sd_sts::COMPLETE) == 0 {
            qemu_log!("HDA: unexpected stream status {status:#x}");
            return Err(Error::StreamError(status));
        }

        Ok(())
    }
}

pub struct OutputStream {
    descriptor_index: usize,
    stream_id: u8,
    format: StreamFormat,
    sample_rate: u32,
    bdl: DmaMemory,
    buffer: DmaMemory,
}

impl OutputStream {
    pub fn new(
        mmio: &MmioRegion,
        descriptor_index: usize,
        stream_id: u8,
        format: StreamFormat,
        sample_rate: u32,
    ) -> HdaResult<Self> {
        let bdl = DmaMemory::zeroed(MAX_BDL_ENTRIES * BdlEntry::SIZE)?;
        let buffer = DmaMemory::zeroed(AUDIO_BUFFER_SIZE)?;

        let stream = Self {
            descriptor_index,
            stream_id,
            format,
            sample_rate,
            bdl,
            buffer,
        };

        // ...

        stream.fill_bdls(BDLS_COUNT - 1)?;
        stream.stop_playback(mmio)?;
        stream.configure(mmio, AUDIO_BUFFER_SIZE as u32, (BDLS_COUNT - 1) as u16);

        Ok(stream)
    }

    pub fn set_format(&mut self, mmio: &MmioRegion, format: StreamFormat, sample_rate: u32) {
        self.format = format;
        self.sample_rate = sample_rate;
        mmio.write16(
            StreamReg::FORMAT.offset(self.descriptor_index),
            format.raw(),
        );
    }

    pub fn play_block(
        &mut self,
        mmio: &MmioRegion,
        completion: &StreamCompletion,
        data: &[u8],
    ) -> HdaResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        let block_len = data.len().min(AUDIO_BUFFER_SIZE);
        let entries = block_len.div_ceil(BDL_ENTRY_SIZE).clamp(1, BDLS_COUNT);
        let last = entries - 1;
        let active_len = entries * BDL_ENTRY_SIZE;

        self.stop_playback(mmio)?;
        completion.clear();

        self.copy_to_buffer(data, block_len, active_len);
        self.fill_bdls(last)?;
        self.configure(mmio, active_len as u32, last as u16);

        fence(Ordering::SeqCst);

        mmio.write32(
            StreamReg::CTL.offset(self.descriptor_index),
            self.stream_control(true),
        );

        completion.wait(active_len, self.sample_rate)?;

        self.stop_playback(mmio)?;

        Ok(())
    }

    pub fn stop_playback(&self, mmio: &MmioRegion) -> HdaResult<()> {
        self.stop(mmio)?;
        self.reset(mmio)?;
        self.clear_status(mmio);
        Ok(())
    }

    fn configure(&self, mmio: &MmioRegion, buffer_len: u32, last_entry: u16) {
        let index = self.descriptor_index;
        let bdl_phys = self.bdl.physical_address() as u64;

        mmio.write32(StreamReg::BDLPL.offset(index), bdl_phys as u32);
        mmio.write32(StreamReg::BDLPU.offset(index), (bdl_phys >> 32) as u32);
        mmio.write32(StreamReg::CBL.offset(index), buffer_len);
        mmio.write16(StreamReg::LVI.offset(index), last_entry);
        mmio.write16(StreamReg::FORMAT.offset(index), self.format.raw());
        mmio.write32(
            StreamReg::CTL.offset(index),
            self.stream_control(false),
        );
    }

    fn stream_control(&self, running: bool) -> u32 {
        let mut value = (self.stream_id as u32 & 0x0F) << sd_ctl::STREAM_TAG_SHIFT;

        if running {
            value |= sd_ctl::DMA_START | sd_ctl::IOCE;
        }

        value
    }

    fn stop(&self, mmio: &MmioRegion) -> HdaResult<()> {
        let ctl = StreamReg::CTL.offset(self.descriptor_index);

        mmio.write32(ctl, self.stream_control(false));

        let start = uptime_millis();

        while (mmio.read32(ctl) & sd_ctl::DMA_START) != 0 {
            if timed_out(start, STREAM_RESET_TIMEOUT_MS) {
                return Err(Error::Timeout);
            }

            noct_sched::yield_now();
        }

        Ok(())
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

    fn copy_to_buffer(&mut self, data: &[u8], block_len: usize, active_len: usize) {
        let dst = self.buffer.as_mut_ptr();

        // SAFETY: block_len <= active_len <= AUDIO_BUFFER_SIZE
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), dst, block_len);

            if block_len < active_len {
                core::ptr::write_bytes(dst.add(block_len), 0, active_len - block_len);
            }
        }
    }

}
