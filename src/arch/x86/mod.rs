pub mod interrupts;
pub mod mem;
pub mod sys;
pub mod timer;

use core::alloc::Layout;

use crate::qemu_log;

#[cfg(target_arch = "x86")]
use noct_cmdline_parser::Cmdline;
use noct_mem::paging::PageFlags;
use noct_spec::units::Size;
use noct_video::{color_layout::ColorLayout, video_mode::VideoMode};

use multiboot2::BootInformation;

#[cfg(target_arch = "x86")]
use core::ffi::CStr;

#[cfg(target_arch = "x86")]
use multiboot2::BootInformationHeader;

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "C" fn __arch_init(multiboot_header: *const BootInformationHeader) -> ! {
    use crate::arch;
    use crate::kmain;
    use noct_cpu::{gdt, idt, tss};

    qemu_log!("Welcome to NocturneOS NK {}!", env!("CARGO_PKG_VERSION"));

    let bootinfo = unsafe { BootInformation::load(multiboot_header).unwrap() };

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

    // {
    //     let num = mb.num;
    //     let size = mb.size;
    //     let addr = mb.addr;
    //     let shndx = mb.shndx;

    //     qemu_log!("NUM: {:08x}", num);
    //     qemu_log!("SIZE: {:08x}", size);
    //     qemu_log!("ADDR: {:08x}", addr);
    //     qemu_log!("SHNDX: {:08x}", shndx);
    // }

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

    mem::paging::preinit(managed_memory_end);

    noct_physmem_alloc::init(&bootinfo);

    tss::init();

    // Update info for `kmain`
    {
        let bitmap_end = noct_physmem_alloc::get_bitmap_range();
        let available_memory_start = bitmap_end.end.next_multiple_of(arch::get_page_size());

        qemu_log!("Range: {bitmap_end:x?}");
        qemu_log!("Memory start: {available_memory_start:x?}");

        let mut info = noct_sysinfo::info_mut();

        info.kernel_cmdline = bootinfo
            .command_line_tag()
            .map(|x| {
                let ptr = x.cmdline().ok().map(|x| x.as_ptr());

                // SAFETY: cmdline's address is static, so can't be moved.
                ptr.map(|x| unsafe { CStr::from_ptr(x as *const _) })
            })
            .flatten()
            .map(|x| Cmdline::new(x.to_str().unwrap()));

        info.installed_memory = Some(managed_memory_end);

        info.available_memory_start = Some(available_memory_start);
    }

    noct_cpu::pat::write_pat();

    timer::pit::init(1000);

    unsafe { x86::irq::enable() };

    kmain(bootinfo);
}

pub fn post_init(boot: &BootInformation) {
    qemu_log!("Post init...");

    // Initialize ACPI

    noct_tools::without_interrupts::without_interrupts(|| {
        if let Err(e) = noct_acpi::init() {
            qemu_log!("ACPI initialization failed! ({e:?})");
        };

        noct_apic::init();
    });

    // Init RTC
    noct_rtc::init();

    // Init video
    let fb = boot.framebuffer_tag().unwrap().unwrap();

    let phys_addr = fb.address();

    let size = (fb.width() * fb.height() * (fb.bpp() as u32 >> 3)) as usize;

    qemu_log!(
        "Framebuffer @ {:#x?} ({}x{}@{})",
        phys_addr,
        fb.width(),
        fb.height(),
        fb.bpp()
    );

    let ptr =
        unsafe { noct_mem::heap::allocate_no_map(Layout::from_size_align_unchecked(size, 0x1000)) };

    // PAT = Write-Combining
    let flags = PageFlags::empty().with_pat(0b100) | PageFlags::Writeable;

    noct_mem::paging::map_pages(phys_addr as _, ptr.addr(), size as _, flags);

    let mut lock = noct_video::CURRENT_VIDEO_MODE.lock();

    *lock = Some(VideoMode::new_graphics(
        ptr,
        phys_addr as _,
        Size::from((fb.width() as _, fb.height() as _)),
        (fb.bpp() >> 3) as _,
        ColorLayout::new(16, 8, 0),
    ));

    qemu_log!("Video initialized");
}
