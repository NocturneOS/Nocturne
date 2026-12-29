use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use bitflags::bitflags;

use crate::{archspec::ArchitectureSpecificRegion, stack_manager::ThreadStack};

bitflags! {
    #[derive(Copy, Clone, PartialEq, Eq)]
    #[repr(C)]
    pub struct ThreadFlags : usize {
        const User = 1 << 0;
        const Raw = 1 << 1;
    }
}

static GLOBAL_TID: AtomicUsize = AtomicUsize::new(0);

pub fn next_tid() -> usize {
    GLOBAL_TID.fetch_add(1, Ordering::Acquire)
}

#[repr(u8)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ThreadState {
    Ready,
    Running,
    Sleeping,
    Waiting,
    Paused,
    Dead,
}

impl From<u8> for ThreadState {
    fn from(value: u8) -> Self {
        match value {
            0 => ThreadState::Ready,
            1 => ThreadState::Running,
            2 => ThreadState::Sleeping,
            3 => ThreadState::Waiting,
            4 => ThreadState::Paused,
            5 => ThreadState::Dead,
            _ => panic!(
                "Conversion from `usize` to `ThreadState` failed! (value was: {})",
                value
            ),
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Default)]
pub enum ThreadPriority {
    High,
    #[default]
    Medium,
    Low,
}

impl ThreadPriority {
    pub fn to_ticks(&self) -> usize {
        match self {
            Self::High => 10,
            Self::Medium => 5,
            Self::Low => 1,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ThreadWaitReason {
    None,
    User,
    InputEvent,
}

#[repr(C)]
pub struct Thread {
    // WARNING: DON'T add / remove / change fields here, it will break the scheduler. Use SAFE ZONE below for that. 
    // WARNING: The scheduler uses offsets to access fields directly, so changing the layout will break it.
    pub id: usize,

    pub process: super::SharedProcess,
    pub flags: ThreadFlags,
    
    pub stack: ThreadStack,
    
    pub entry_point: usize,
    
    pub arch_specific_region: ArchitectureSpecificRegion,
    
    // SAFE ZONE: Add or remove fields here, it won't change the scheduler behaviour.
    pub state: AtomicU8,
    pub last_error: AtomicUsize,

    pub wait_reason: spin::Mutex<ThreadWaitReason>,

    pub priority: ThreadPriority,
    pub time_quantum: AtomicUsize,

    pub cpu_time_ns: AtomicU64,       // nanoseconds
    pub last_started_ns: AtomicU64,   // nanoseconds
}

// Assert that offsets are valid for our assembly code.
#[cfg(target_arch = "x86")]
const _: &[()] = &[
    assert!(core::mem::offset_of!(Thread, id) == 0),
    assert!(core::mem::offset_of!(Thread, process) == 4),
    assert!(core::mem::offset_of!(Thread, flags) == 8),
    assert!(core::mem::offset_of!(Thread, stack) == 12),
    assert!(core::mem::offset_of!(Thread, stack.stack_pointer) == 12),
    assert!(core::mem::offset_of!(Thread, stack.stack_addr) == 16),
    assert!(core::mem::offset_of!(Thread, stack.stack_size) == 20),
    assert!(core::mem::offset_of!(Thread, arch_specific_region) == 0x28),
    assert!(core::mem::offset_of!(Thread, arch_specific_region.fxsave_region) == 0x28),
    assert!(core::mem::offset_of!(Thread, arch_specific_region.tss_kernel_stack) == 0x2C),
];

#[cfg(target_arch = "x86_64")]
const _: &[()] = &[
    assert!(core::mem::offset_of!(Thread, id) == 0),
    assert!(core::mem::offset_of!(Thread, process) == 0x8),
    assert!(core::mem::offset_of!(Thread, flags) == 0x10),
    assert!(core::mem::offset_of!(Thread, stack) == 0x18),
    assert!(core::mem::offset_of!(Thread, stack.stack_pointer) == 0x18),
    assert!(core::mem::offset_of!(Thread, stack.stack_addr) == 0x20),
    assert!(core::mem::offset_of!(Thread, stack.stack_size) == 0x28),
    assert!(core::mem::offset_of!(Thread, arch_specific_region) == 0x50),
    assert!(core::mem::offset_of!(Thread, arch_specific_region.fxsave_region) == 0x50),
    assert!(core::mem::offset_of!(Thread, arch_specific_region.tss_kernel_stack) == 0x58),
    ];

// impl Drop for Thread {
//     fn drop(&mut self) {
//         qemu_log!("Thread is dropped!");
//     }
// }
