use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

use noct_audio::AudioDevice;
use noct_logger::qemu_log;

use crate::{
    HdaCard,
    codec::{AmpCapabilities, StreamFormat, amp},
    error::{Error, HdaResult},
    stream::AUDIO_BUFFER_SIZE,
    verb::{Parameter, Verb4, get_parameter, verb_4},
};

pub(crate) struct HdaAudioDevice(&'static HdaCard);

/// Continued implementation of [`HdaCard`].
impl HdaCard {
    pub fn playback(&self, data: &[u8]) -> HdaResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        let _guard = self.acquire_playback();
        let mut stream = self.stream.lock();
        let mut loaded = 0;

        while loaded < data.len() {
            let end = (loaded + AUDIO_BUFFER_SIZE).min(data.len());

            stream.play_block(&self.mmio, &self.stream_completion, &data[loaded..end])?;
            loaded = end;
        }

        Ok(())
    }

    pub fn set_volume(&self, left: u8, right: u8) -> HdaResult<()> {
        let left = left.min(100);
        let right = right.min(100);

        self.volume
            .store(((left as u16) << 8) | right as u16, Ordering::Relaxed);

        let paths = self.output_paths.lock();

        for path in paths.iter() {
            let caps = AmpCapabilities(self.send_verb(get_parameter(
                path.codec,
                path.dac,
                Parameter::OutputAmplifierCapabilities,
            ))?);
            let steps = caps.num_steps();

            if steps == 0 {
                continue;
            }

            let left_gain = (left as u32 * steps as u32 / 100) as u16;
            let right_gain = (right as u32 * steps as u32 / 100) as u16;

            let left_mute = if left == 0 && caps.has_mute() {
                amp::MUTE
            } else {
                0
            };
            let right_mute = if right == 0 && caps.has_mute() {
                amp::MUTE
            } else {
                0
            };

            self.send_verb(verb_4(
                path.codec,
                path.dac,
                Verb4::SetAmplifierGainMute,
                amp::SET_OUTPUT | amp::SET_LEFT | left_mute | (left_gain & amp::GAIN_MASK),
            ))?;

            self.send_verb(verb_4(
                path.codec,
                path.dac,
                Verb4::SetAmplifierGainMute,
                amp::SET_OUTPUT | amp::SET_RIGHT | right_mute | (right_gain & amp::GAIN_MASK),
            ))?;
        }

        Ok(())
    }

    pub fn set_rate(&self, rate: u32) -> HdaResult<()> {
        let format = stream_format_for_rate(rate).ok_or(Error::UnsupportedRate)?;
        let paths = self.output_paths.lock();

        for path in paths.iter() {
            self.send_verb(verb_4(
                path.codec,
                path.dac,
                Verb4::SetConverterFormat,
                format.raw(),
            ))?;
        }

        let mut stream = self.stream.lock();
        stream.set_format(&self.mmio, format, rate);
        self.sample_rate.store(rate, Ordering::Relaxed);

        Ok(())
    }

    pub fn stop_stream(&self) -> HdaResult<()> {
        let _guard = self.acquire_playback();
        let stream = self.stream.lock();

        stream.stop_playback(&self.mmio)?;
        self.stream_completion.clear();

        Ok(())
    }

    fn acquire_playback(&self) -> PlaybackGuard<'_> {
        while self
            .playback_busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            noct_sched::yield_now();
        }

        PlaybackGuard(&self.playback_busy)
    }
}

impl AudioDevice for HdaAudioDevice {
    fn open(&self) {
        qemu_log!("Intel HDA: opened");
        self.0.stream_completion.clear();
    }

    fn set_volume(&self, left: u8, right: u8) {
        if let Err(error) = self.0.set_volume(left, right) {
            qemu_log!("Intel HDA: cannot set volume: {error:?}");
        }
    }

    fn set_rate(&self, rate: u32) {
        match self.0.set_rate(rate) {
            Ok(()) => {
                qemu_log!("Intel HDA: sample rate set to {rate} Hz");
            }
            Err(error) => {
                qemu_log!("Intel HDA: cannot set sample rate {rate}: {error:?}");
            }
        }
    }

    fn write(&self, data: &[u8]) {
        if let Err(error) = self.0.playback(data) {
            qemu_log!("Intel HDA: playback failed: {error:?}");
        }
    }

    fn name(&self) -> &str {
        "Intel HDA"
    }

    fn close(&self) {
        qemu_log!("Intel HDA: closed");

        if let Err(error) = self.0.stop_stream() {
            qemu_log!("Intel HDA: failed to stop stream: {error:?}");
        }
    }
    
    fn get_volume(&self) -> (u8, u8) {
        let volume = self.0.volume.load(Ordering::Relaxed);

        ((volume >> 8) as u8, volume as u8)
    }

    fn get_rate(&self) -> u32 {
        self.0.sample_rate.load(Ordering::Relaxed)
    }
}

pub(crate) fn register(card: &'static HdaCard) -> usize {
    noct_audio::register_device(Box::new(HdaAudioDevice(card)))
}

struct PlaybackGuard<'a>(&'a AtomicBool);

impl Drop for PlaybackGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn stream_format_for_rate(rate: u32) -> Option<StreamFormat> {
    let (base_44k, mult, div) = match rate {
        48_000 => (false, 0, 0),
        44_100 => (true, 0, 0),
        96_000 => (false, 1, 0),
        88_200 => (true, 1, 0),
        192_000 => (false, 3, 0),
        176_400 => (true, 3, 0),
        32_000 => (false, 1, 2),
        24_000 => (false, 0, 1),
        22_050 => (true, 0, 1),
        16_000 => (false, 0, 2),
        11_025 => (true, 0, 3),
        8_000 => (false, 0, 5),
        _ => return None,
    };

    let mut value = ((2 - 1) as u16) | (1 << StreamFormat::BITS_SHIFT);

    if base_44k {
        value |= StreamFormat::BASE_44K;
    }

    value |= ((div as u16) << StreamFormat::DIV_SHIFT)
        | ((mult as u16) << StreamFormat::MULT_SHIFT);

    Some(StreamFormat(value))
}
