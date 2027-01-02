#![no_std]

use noct_elf::load::LoadInfo;
use noct_mem::{addrspace_manager::abi::ProcessAbi, paging::PageFlags};

use alloc::{string::ToString, sync::Arc};
use elf::endian::LittleEndian;
use noct_logger::qemu_log;
use noct_sched::{
    process::{Process, ProcessHandle},
    thread::{ThreadFlags, ThreadPriority},
};
use noct_tools::align_value;

use crate::args::LaunchArgs;

extern crate alloc;

pub mod args;
pub mod error;
pub use error::LoadError;

pub fn spawn(path: &str, _args: &[&str]) -> Result<Arc<ProcessHandle>, LoadError> {
    // Load data before turning of interrupts.
    let data = match noct_fs::read_file(path) {
        Ok(data) => data,
        Err(e) => {
            return Err(LoadError::System(e));
        }
    };

    let elf = match elf::ElfBytes::<LittleEndian>::minimal_parse(&data) {
        Ok(elf) => elf,
        Err(err) => {
            return Err(err.into());
        }
    };
    
    // 32-bit system allows executing only 32-bit binaries.
    #[cfg(target_arch = "x86")]
    {
        use elf::file::Class;
        
        if elf.ehdr.class != Class::ELF32 {
            return Err(LoadError::UnsupportedArchitecture);
        }
    }

    // TODO: Add backward-compatibility (running x86 progs on x64) support.
    // #[cfg(any(target_arch = "x86_64"))]
    // {
    //     use elf::abi::*;

    //     if matches!(elf.ehdr.e_machine, EM_386) {
    //         // But currently I didn't implement the compatibility layer/support.
    //         return Err(LoadError::UnsupportedArchitecture);
    //     }
    // }
    
    // x86-family system allows executing x86 binaries.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let abi = {
        // let is_x86_64 = elf.ehdr.e_machine == elf::abi::EM_X86_64;
        // let is_386 = elf.ehdr.e_machine == elf::abi::EM_386;
        // let is_ia_64 = elf.ehdr.e_machine == elf::abi::EM_IA_64;
        
        // if !(is_x86_64 || is_386 || is_ia_64) {
        //     return Err(LoadError::UnsupportedArchitecture);
        // }

        use elf::{abi::{EM_386, EM_X86_64}, file::Class::{ELF32, ELF64}};

        let runtime_64 = cfg!(target_arch = "x86_64");

        match (runtime_64, elf.ehdr.class, elf.ehdr.e_machine) {
            (true, ELF64, EM_X86_64) => ProcessAbi::Native,
            (true, ELF32, EM_386) => ProcessAbi::Compat32,
            (false, ELF32, EM_386) => ProcessAbi::Native,
            _ => return Err(LoadError::UnsupportedArchitecture)
        }
    };

    qemu_log!("ABI: {abi:?}");

    // Turn interrupts off.
    let il = noct_sync::interrupt_locker::InterruptLocker::lock();

    let proc = noct_sched::create_process_inherit(path, abi);

    //////

    let segments = elf.segments().unwrap();

    for i in segments.iter() {
        qemu_log!("PH: {i:x?}");

        if i.p_type != elf::abi::PT_LOAD {
            continue;
        }

        let ph_data = match elf.segment_data(&i) {
            Ok(data) => data,
            Err(e) => {
                qemu_log!("Error happened during load! ({e})");

                noct_sched::discard_process_entry(proc.id);

                return Err(LoadError::ElfParser(e));
            }
        };

        let page_count = {
            let start_addr = (i.p_vaddr & !0xfff) as usize;
            let end_addr = align_value((i.p_vaddr + i.p_memsz) as _, noct_mem::get_page_size());

            (end_addr - start_addr) / noct_mem::get_page_size()
        };

        unsafe {
            let addrspace = proc.address_space.pseudo_lock();

            let physical_allocation = addrspace
                .alloc_map_multiple_pages(
                    (i.p_vaddr as usize) & !0xfff,
                    page_count * noct_mem::get_page_size(),
                    PageFlags::Writeable | PageFlags::Userspace,
                )
                .unwrap();

            addrspace
                .map_pages_pa(
                    &physical_allocation,
                    (i.p_vaddr as usize) & !0xfff,
                    PageFlags::Writeable | PageFlags::Userspace,
                )
                .unwrap();

            {
                addrspace
                    .self_map_data(&physical_allocation, |area| {
                        qemu_log!(
                            "[{physical_allocation:x?}] Zeroing: {:?} (then {} bytes will be copied)",
                            area.as_ptr_range(),
                            ph_data.len()
                        );

                        // Zero out whole area to avoid user programs access some garbage and kernel data.
                        area.fill(0);

                        // `i.p_vaddr` has unaligned addresses sometimes.
                        // `area` is a page-aligned and page-multiple sized slice, so
                        // we should take offset into account.
                        let offset = (i.p_vaddr as usize) & 0xfff;

                        area[offset..][..ph_data.len()].copy_from_slice(ph_data);
                    });
            }

            let _ = addrspace;

            proc.program_image
                .as_ref()
                .unwrap()
                .pseudo_lock()
                .loaded_segments
                .push(LoadInfo {
                    physical_allocation: physical_allocation as _,
                    virtual_addr: i.p_vaddr as _,
                    page_count,
                });
        }
    }

    proc.recalculate_heap();

    qemu_log!("Args: {path:?} + {_args:?}");

    let mut launch = LaunchArgs::new();

    for arg in _args {
        launch = launch.arg((*arg).to_string());
    }

    let values = launch.finalize(abi, proc.address_space.get().user_space_top_addr())?;

    qemu_log!("Upper stack dump: {values:08x?}");

    let pid = proc.id;

    if noct_sched::create_thread(
        Arc::clone(&proc),
        unsafe { core::mem::transmute(elf.ehdr.e_entry as usize) },
        1024 << 10, // Stack size = 1 MB
        ThreadPriority::Medium,
        ThreadFlags::User,
        None,
        &values,
    )
    .is_none()
    {
        // Do not leave a process that will never run in the process table.
        noct_sched::discard_process_entry(pid);

        return Err(LoadError::ThreadCreationFail);
    }

    drop(values);

    ////////

    let hdl = Process::into_handle(proc);

    // I put it here for semantics, it doesn't make sense.
    drop(il);

    Ok(hdl)
}
