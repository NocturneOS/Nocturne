use core::ffi::CStr;

use multiboot2::{BootInformation, BootInformationHeader};
use noct_cmdline_parser::Cmdline;
use noct_cpu::{gdt, idt, tss};
use noct_mem::paging;

use crate::arch::x86::{interrupts, sys, timer};
use crate::{arch, kmain, qemu_log};

#[unsafe(no_mangle)]
pub extern "C" fn __arch_init(header: *const BootInformationHeader) -> ! {
    qemu_log!("Welcome to NocturneOS NK {}!", env!("CARGO_PKG_VERSION"));

    let bootinfo = unsafe { BootInformation::load(header).unwrap() };

    qemu_log!(
        "Header area: {:#x?} - {:#x?}",
        bootinfo.start_address(),
        bootinfo.end_address()
    );

    qemu_log!(
        "Bootloader: {:?}",
        bootinfo.boot_loader_name_tag().unwrap().name()
    );

    qemu_log!(
        "Command line: {:?}",
        bootinfo.command_line_tag().and_then(|x| x.cmdline().ok())
    );
    qemu_log!("Modules count: {:?}", bootinfo.module_tags().count());

    for i in bootinfo.module_tags() {
        qemu_log!(
            "- {:?} <{:#x?} - {:#x?}>",
            i.cmdline().unwrap(),
            i.start_address() as *const usize,
            i.end_address() as *const usize
        );
    }

    qemu_log!(
        "Memory: {} KB (lower) / {} KB (upper)",
        bootinfo.basic_memory_info_tag().unwrap().memory_lower(),
        bootinfo.basic_memory_info_tag().unwrap().memory_upper()
    );

    for i in bootinfo.memory_map_tag().unwrap().memory_areas() {
        qemu_log!(
            "- {:?} <{:08x} - {:08x}>",
            i.typ(),
            i.start_address(),
            i.end_address()
        );
    }

    // Fill system info

    sys::init(&bootinfo);

    gdt::init();
    idt::init();

    interrupts::exceptions::register_exceptions();
    noct_pic::init();

    let managed_memory_end = bootinfo
        .memory_map_tag()
        .unwrap()
        .memory_areas()
        .iter()
        .filter(|x| x.typ() == multiboot2::MemoryAreaType::Available)
        .map(|x| x.end_address() as usize)
        .max()
        .expect("No available memory areas in memory map")
        .next_multiple_of(arch::get_page_size());

    paging::preinit(managed_memory_end);

    noct_physmem_alloc::init(&bootinfo);

    tss::init();

    // Update info for `kmain`
    {
        let bitmap_end = noct_physmem_alloc::get_bitmap_range();
        let available_memory_start = bitmap_end.end.next_multiple_of(arch::get_page_size());

        let mut info = noct_sysinfo::info_mut();

        info.kernel_cmdline = bootinfo
            .command_line_tag()
            .map(|x| {
                let ptr = x.cmdline().ok().map(|x| x.as_ptr());

                // SAFETY: cmdline's address is static, so can't be moved.
                ptr.map(|x| unsafe { CStr::from_ptr(x as *const _) })
            })
            .flatten()
            .map(|x| Cmdline::new(&x.to_str().unwrap()));

        info.installed_memory = Some(managed_memory_end);

        info.available_memory_start = Some(available_memory_start);
    }

    noct_cpu::pat::write_pat();

    timer::pit::init(1000);

    unsafe { x86::irq::enable() };

    kmain(bootinfo);
}

// After memory is initialized, some hardware will require additional setup.
pub fn post_init(boot: &BootInformation) {
    // qemu_log!("Post init...");

    crate::arch::x86::post_init(boot);
}
