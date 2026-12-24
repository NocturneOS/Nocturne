use core::arch::asm;

use spin::Mutex;

use crate::{arch, qemu_log, unwind_resolve};

static IS_BACKTRACING: Mutex<bool> = Mutex::new(false);

#[repr(C, packed)]
pub struct Frame {
    fp: *const usize, // Frame pointer
    lr: *const usize, // Return address
}

pub unsafe extern "C" fn backtrace_extern(bp: usize) {
    if *IS_BACKTRACING.lock() {
        qemu_log!("Recursive backtracing is stopped.");

        arch::halt_forever();
    }

    *IS_BACKTRACING.lock() = true;

    let mut frame = bp as *const Frame;
    let mut depth = 0;
    let mut prev_fp = 0usize;

    // Limit the backtrace with 32 entries for now.
    while !frame.is_null() && depth < 32 {
        let fp = frame.addr();
        if fp <= prev_fp {
            break;
        }
        prev_fp = fp;

        let f = unsafe { &*frame };
        let return_addr = f.lr.addr().saturating_sub(1);

        if return_addr == 0 {
            break;
        }

        let name = unwind_resolve::resolve_symbol(return_addr).unwrap_or("<unknown>");

        qemu_log!("-  {:#x} | {}", return_addr, name);

        frame = f.fp as *const _;
        depth += 1;
    }

    *IS_BACKTRACING.lock() = false;
}

pub unsafe extern "C" fn backtrace() {
    let mut bp: usize;

    #[cfg(target_arch = "x86")]
    unsafe {
        asm!("mov {}, ebp", out(reg) bp)
    };

    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("mov {}, rbp", out(reg) bp);
    }

    unsafe { backtrace_extern(bp) };
}
