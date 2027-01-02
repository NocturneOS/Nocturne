use noct_cpu::CPURegisters;
use noct_logger::qemu_log;

mod audio;
mod env;
mod error;
mod event;
mod exit;
mod dir;
mod fd;
mod mem;
mod metrics;
mod proc;
mod rand;
mod thread;
mod time;
mod video;

pub type SyscallResult = Result<usize, noct_io::error::Error>;
pub type SyscallHandler = fn(usize, usize, usize, usize, usize) -> SyscallResult;

#[rustfmt::skip]
const SYSCALL_HANDLERS: &[SyscallHandler] = &[
    exit::exit,             // 0
    exit::process_exit,     // 1
    
    error::geterror,        // 2
    
    proc::waitpid,          // 3
    
    fd::open,               // 4
    fd::close,              // 5
    fd::read,               // 6
    fd::write,              // 7
    fd::seek,               // 8
    fd::tell,               // 9

    mem::sbrk,              // 10

    event::open,            // 11

    fd::flush,              // 12

    time::sleep_millis,     // 13
    time::sleep_nanos,      // 14

    proc::yield_now,        // 15

    video::video_acquire,   // 16

    env::getcwd,            // 17

    env::chdir,             // 18

    proc::run,              // 19

    mem::mrequest,          // 20
    mem::mfree,             // 21

    time::gettimeofday,     // 22

    video::control,         // 23
    video::release,         // 24

    dir::getdirents,        // 25

    rand::fillrandom,       // 26

    audio::open,            // 27
    audio::manage,          // 28
    audio::write,           // 29
    audio::read,            // 30
    audio::close,           // 31

    thread::create,         // 32
    
    metrics::getmetrics,    // 33

    proc::getpid,           // 34

    thread::threadinfo,     // 35

    // futex_make
    // futex_wait
    // futex_wake
    //
    // ipc_open
    // ipc_close  (IPC will use `write`/`read` for operations)
    //
    // net_open
    // net_accept
    // net_listen
    // net_close
    //
];

#[unsafe(no_mangle)]
pub extern "C" fn syscall_handler(regs: &mut CPURegisters) {
    #[cfg(target_arch = "x86_64")]
    use noct_mem::addrspace_manager::abi::ProcessAbi;

    #[cfg(target_arch = "x86_64")]
    let compat32 = noct_sched::this_process().address_space.get().abi == ProcessAbi::Compat32;

    #[cfg(target_arch = "x86")]
    let (nr, arg1, arg2, arg3, arg4, arg5) = (
        regs.eax as usize,
        regs.ebx as usize,
        regs.ecx as usize,
        regs.edx as usize,
        regs.esi as usize,
        regs.edi as usize,
    );

    #[cfg(target_arch = "x86_64")]
    let (nr, arg1, arg2, arg3, arg4, arg5) = if compat32 {
        // 32-bit x86 syscall ABI (int 0x80): eax, ebx, ecx, edx, esi, edi.
        // NOTE: The double cast (_ -> u32 -> usize) is important!
        (
            regs.rax as u32 as usize,
            regs.rbx as u32 as usize,
            regs.rcx as u32 as usize,
            regs.rdx as u32 as usize,
            regs.rsi as u32 as usize,
            regs.rdi as u32 as usize,
        )
    } else {
        // x86_64 SysV syscall ABI: rax, rdi, rsi, rdx, r10, r8.
        (
            regs.rax as usize,
            regs.rdi as usize,
            regs.rsi as usize,
            regs.rdx as usize,
            regs.r10 as usize,
            regs.r8 as usize,
        )
    };

    qemu_log!("System call: {nr}");

    if let Some(handler) = SYSCALL_HANDLERS.get(nr) {
        let result = handler(arg1, arg2, arg3, arg4, arg5);

        // If the call was successful, the result is being returned
        // If error was encountered, the error code is being translated into u32
        // (see noct_io::error::Error, it's the enum's underlying type) then into isize,
        // gets negated and then casted into usize.
        let raw_result = match result {
            Ok(val) => val,
            Err(e) => (-((e as u32) as isize)) as usize
        };

        #[cfg(target_arch = "x86")]
        {
            regs.eax = raw_result as u32;
        }
        #[cfg(target_arch = "x86_64")]
        {
            if compat32 {
                regs.rax = (raw_result as u32) as u64;
            } else {
                regs.rax = raw_result as u64;
            }
        }
    } else {
        qemu_log!("Error: no syscall handle for id: 0x{nr:x}");
    }
}

// TODO: Is this definition and following initialization function should be in arch-specific crate (like `noct-cpu`)?
unsafe extern "C" {
    // Defined in src/arch/x86_64/asm/syscall.s
    fn __syscall_handler64();
}

pub fn init() {
    #[cfg(target_arch = "x86_64")]
    {
        use noct_cpu::x86_64::PrivilegeLevel;
        use noct_cpu::x86_64::VirtAddr;
        use noct_cpu::x86_64::registers::control::Efer;
        use noct_cpu::x86_64::registers::control::EferFlags;
        use noct_cpu::x86_64::registers::model_specific::{LStar, SFMask, Star};
        use noct_cpu::x86_64::registers::rflags::RFlags;
        use noct_cpu::x86_64::structures::gdt::SegmentSelector;
        use noct_logger::qemu_log;

        // Enable `syscall/sysret` support
        unsafe {
            Efer::update(|x| {
                *x |= EferFlags::SYSTEM_CALL_EXTENSIONS;
            })
        };

        // RFLAGS on system call
        qemu_log!("RFLAGS: {:x?}", SFMask::read());

        SFMask::update(|x| *x |= RFlags::INTERRUPT_FLAG);

        Star::write(
            SegmentSelector::new(4, PrivilegeLevel::Ring3),
            SegmentSelector::new(3, PrivilegeLevel::Ring3),
            SegmentSelector::new(1, PrivilegeLevel::Ring0),
            SegmentSelector::new(2, PrivilegeLevel::Ring0),
        )
        .unwrap();

        // Point CPU where lowlevel syscall handler is
        LStar::write(VirtAddr::new(__syscall_handler64 as *const () as _));
    }

    // 32-bit backward compatibility and common syscall entry for x86_32.
    noct_interrupts::handler::register_interrupt_handler(0x80, syscall_handler);
}
