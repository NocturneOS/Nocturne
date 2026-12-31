use core::sync::atomic::AtomicPtr;

pub struct Corb {
    corb: AtomicPtr<u32>,
    corb_entry_count: usize,
}

pub struct Rirb {
    rirb: AtomicPtr<u32>,
    rirb_entry_count: usize,
}
