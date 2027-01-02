use core::ffi::{CStr, c_char};

use alloc::{string::ToString, vec::Vec};
use noct_elfloader::LoadError;
use noct_io::error::Error;

use bitflags::bitflags;
use noct_logger::qemu_println;
use noct_mem::addrspace_manager::abi::ProcessAbi;

bitflags! {
    pub struct ProgramRunFlags: u32 {
        const NoStdin  = 1 << 0;
        const NoStdout = 1 << 1;
        const NoStderr = 1 << 2;

        const PipedStdin  = 1 << 3;
        const PipedStdout = 1 << 4;
        const PipedStderr = 1 << 5;
    }
}

/// Spawns a new process.
///
/// Returns -errno if ELF loading error happened.
/// Returns a new process' PID otherwise. (errno is set to 0)
pub fn run(
    path_ptr: usize,
    arguments_ptr: usize,
    args_len: usize,
    flags: usize,
    _: usize,
) -> Result<usize, Error> {
    let abi = noct_sched::this_process().address_space.get().abi;

    // XXX: Think on how to verify path.
    let path = crate::mem::usermem::copy_user_string(path_ptr)?;
    let args = {
        crate::mem::usermem::verify_ptr_range::<*const c_char>(arguments_ptr, args_len)
            .ok_or(Error::MemoryError)
    }?;

    // TODO: Make a set of tools that simplify syscall data processing from different ABIs.
    let arguments_str = match abi {
        ProcessAbi::Native => {
            let arguments = unsafe { core::slice::from_raw_parts(args, args_len) };

            arguments
                .iter()
                .map(|&x| unsafe { CStr::from_ptr(x) }.to_string_lossy().to_string())
                .collect::<Vec<_>>()
        }
        ProcessAbi::Compat32 => {
            // The target here is to narrow ptr reads to u32 reads (like 32-bit machines do). 
            let mut new_args = Vec::new();

            let start = args.addr();
            let end = start + (args_len * abi.word_size());

            for i in (start..end).step_by(abi.word_size()) {
                let arg = unsafe { (i as *const u32).read() };

                new_args.push(arg as *const c_char);
            }
            
            new_args
                .iter()
                .map(|&x| unsafe { CStr::from_ptr(x) }.to_string_lossy().to_string())
                .collect::<Vec<_>>()
        },
    };

    qemu_println!("Args: {arguments_str:?}");

    let _flags = ProgramRunFlags::from_bits_truncate(flags as _);

    let hdl = match noct_elfloader::spawn(&path, &arguments_str) {
        Ok(hdl) => Ok(hdl),
        Err(LoadError::System(e)) => Err(e as _),
        Err(LoadError::InvalidELFType | LoadError::UnsupportedArchitecture) => {
            Err(Error::ExecFormat as _)
        }
        Err(_) => Err(Error::InvalidArgument as _),
    }?;

    Ok(hdl.pid)
}

pub fn waitpid(pid: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    // TODO: Parse the status pointer and options (WNOHANG) once the ABI is settled.
    match noct_sched::waitpid(pid) {
        Ok(code) => Ok(code as usize),
        Err(noct_sched::WaitError::NoChild) => Err(Error::NoChild),
        Err(noct_sched::WaitError::SelfWait) => Err(Error::InvalidArgument),
    }
}

pub fn getpid(_: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    Ok(noct_sched::this_process().id)
}

pub fn yield_now(_: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    noct_sched::yield_now();

    Ok(0)
}
