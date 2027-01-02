use core::sync::atomic::{AtomicBool, Ordering};

use noct_audio::AudioDevice;
use noct_logger::qemu_log;

use crate::Ac97Card;

impl Ac97Card {
    pub fn acquire_playback(&self) -> PlaybackGuard<'_> {
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            noct_sched::yield_now();
        }

        PlaybackGuard(&self.busy)
    }
}

impl AudioDevice for Ac97Card {
    fn open(&self) {
        qemu_log!("AC'97: opened");

        self.clear_status();
    }

    /// Volume is in range 0 - 100.
    fn set_volume(&self, left: u8, right: u8) {
        let left = left.min(100) as u32;
        let right = right.min(100) as u32;

        self.volume.store(((left << 8) | right) as _, Ordering::Relaxed);

        let left_master = ((100 - left) * 63 / 100) as u8;
        let right_master = ((100 - right) * 63 / 100) as u8;
        let left_pcm = ((100 - left) * 31 / 100) as u8;
        let right_pcm = ((100 - right) * 31 / 100) as u8;

        self.set_master_volume(left_master, right_master, false);
        self.set_pcm_volume(left_pcm, right_pcm, false);
    }

    fn set_rate(&self, rate: u32) {
        let Ok(rate) = u16::try_from(rate) else {
            qemu_log!("AC'97: invalid sample rate {rate}");
            return;
        };

        match self.set_sample_rate(rate) {
            Ok(()) => {
                qemu_log!("AC'97: sample rate set to {rate} Hz");
            }
            Err(error) => {
                qemu_log!("AC'97: cannot set sample rate {rate}: {error:?}");
            }
        }
    }

    fn write(&self, data: &[u8]) {
        if let Err(error) = self.playback(data) {
            qemu_log!("AC'97: playback failed: {error:?}");
        }
    }

    fn name(&self) -> &str {
        "AC'97"
    }

    fn close(&self) {
        qemu_log!("AC'97: closed");

        let _guard = self.acquire_playback();

        self.stop();
        let _ = self.reset_channel();
        self.clear_status();
    }
    
    fn get_volume(&self) -> (u8, u8) {
        let vol = self.volume.load(Ordering::Relaxed);

        let (l, r) = ((vol >> 8) & 0xff, vol & 0xff);

        (l as u8, r as u8)
    }
    
    fn get_rate(&self) -> u32 {
        self.sample_rate.load(Ordering::Relaxed) as _
    }
}

pub struct PlaybackGuard<'a>(&'a AtomicBool);

impl Drop for PlaybackGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
