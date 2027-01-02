use core::sync::atomic::Ordering;

use alloc::vec;
use alloc::vec::Vec;
use noct_io::error::Error;
use noct_sched::thread::{ThreadFlags, ThreadPriority};

use crate::mem::usermem::verify_ptr_range_mut;

pub fn create(
    entry_point: usize,
    stack_bottom: usize,
    stack_size: usize,
    arg: usize,
    _: usize,
) -> Result<usize, Error> {
    // TODO: The stack memory block should come from user, not from kernel!
    // TODO: Check `entry_point` pointer validity!!!

    let _ = verify_ptr_range_mut::<u8>(stack_bottom, stack_size).ok_or(Error::MemoryError)?;

    if stack_size < noct_sched::MIN_STACK_SIZE {
        return Err(Error::InvalidArgument);
    }

    let thread = noct_sched::create_thread(
        noct_sched::this_process(),
        unsafe { core::mem::transmute(entry_point) },
        stack_size,
        ThreadPriority::Medium,
        ThreadFlags::User,
        Some(stack_bottom),
        &[arg]
    );

    thread.ok_or(Error::InvalidArgument)
}

pub fn threadinfo(
    tid: usize,    // or usize::MAX for current thread.
    out_buffer: usize,
    buffer_size: usize,
    _: usize,
    _: usize,
) -> Result<usize, Error> {
    let thread= if tid == usize::MAX {
        noct_sched::this_thread()
    } else {
        if let Some(t) = noct_sched::get_thread(tid) {
            t
        } else {
            return Err(Error::NotFound);
        }
    };

    let mut buf: Vec<u8> = vec![];

    // 0
    buf.extend_from_slice(&(thread.id as u64).to_ne_bytes());
    // 8
    buf.extend_from_slice(&thread.state.load(Ordering::Relaxed).to_ne_bytes());
    // 9
    buf.extend_from_slice(&(thread.priority as u8).to_ne_bytes());
    // 10
    buf.extend_from_slice(&noct_sched::thread_cpu_time(&thread).to_ne_bytes());

    let out_buf = crate::mem::usermem::verify_ptr_range_mut::<u8>(out_buffer, buffer_size)
        .ok_or(Error::MemoryError)?;

    if buffer_size < buf.len() {
        return Err(Error::MemoryError);
    }

    let write_count = buffer_size.min(buf.len());

    unsafe { out_buf.copy_from_nonoverlapping(buf.as_ptr(), write_count) };

    Ok(write_count)  // return written bytes count
}