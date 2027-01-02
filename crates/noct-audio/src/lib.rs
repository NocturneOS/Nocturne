#![no_std]

extern crate alloc;

use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

pub static AUDIO_DEVICE_GLOBAL_ID: AtomicUsize = AtomicUsize::new(0);
pub static AUDIO_DEVICES: spin::Once<spin::RwLock<Vec<AudioEntity>>> = spin::Once::new();

pub enum AudioEntity {
    Card(Box<dyn AudioCard>), // <- maybe devices should be in the card itself, exposed via traits...
    Device(Box<dyn AudioDevice>),
}

pub trait AudioCard: Send + Sync {
    fn name(&self) -> &str;
    fn devices(&self) -> &[&dyn AudioDevice];
}

pub trait AudioDevice: Send + Sync {
    fn open(&self);
    fn set_volume(&self, l: u8, r: u8);
    fn set_rate(&self, rate: u32);
    fn get_volume(&self) -> (u8, u8);
    fn get_rate(&self) -> u32;
    fn write(&self, data: &[u8]);
    fn name(&self) -> &str;
    fn close(&self);
}

pub fn generate_id() -> usize {
    AUDIO_DEVICE_GLOBAL_ID.fetch_add(1, Ordering::AcqRel)
}

/// Register an audio output device and return its global ID.
pub fn register_device(device: Box<dyn AudioDevice>) -> usize {
    let id = generate_id();

    AUDIO_DEVICES
        .get()
        .expect("Audio subsystem is not initialized!")
        .write()
        .push(AudioEntity::Device(device));

    id
}

// Get device by its index
#[inline]
pub fn with_device<F: FnOnce(&dyn AudioDevice) -> R, R>(index: usize, f: F) -> Option<R> {
    let devs = AUDIO_DEVICES
        .get()
        .expect("Audio subsystem not initialized!")
        .read();

    devs.get(index).map(|v| match v {
        AudioEntity::Card(audio_card) => todo!(),
        AudioEntity::Device(audio_device) => f(audio_device.as_ref()),
    })
}

pub fn init() {
    AUDIO_DEVICES.call_once(|| spin::RwLock::new(vec![]));
}
