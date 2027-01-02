#![no_std]
#![feature(get_disjoint_mut_helpers)]
#![feature(core_io)]

use core::panic::PanicInfo;

use alloc::boxed::Box;
use multiboot2::BootInformation;
use noct_elfloader::LoadError;
use noct_io::error::Error;
use noct_logger::qemu_log;
use noct_mem::{heap, paging::PageFlags};
use noct_memdisk::MemoryDisk;
use noct_tty::tty_println;

mod arch;
mod mem;
mod syscalls;
mod time;
mod unwind;
mod unwind_resolve;

extern crate alloc;

pub static BOOT_INFO_ADDR: spin::Once<usize> = spin::Once::new();

// This entry point is called from `arch_init`.
fn kmain(boot_info: BootInformation<'static>) -> ! {
    // Now `__arch_init` initialized paging and PMM for us.
    // To make kernel fully initialized we should initialize heap.

    BOOT_INFO_ADDR.call_once(|| boot_info.as_ptr().addr());

    heap::init();

    crate::arch::post_init(&boot_info);

    noct_sched::init();

    // {
    //     qemu_log!("Creating 32 processes...");

    //     let procs: [_; 32] = core::array::from_fn(|_| noct_sched::create_process("proc", "?"));

    //     qemu_log!("32 processes have been created!");

    //     core::mem::drop(procs);

    //     let proc = noct_sched::this_process();

    //     for _ in 0..32 {
    //         noct_sched::create_thread(
    //             alloc::sync::Arc::clone(&proc),
    //             move || {
    //                 let id = noct_sched::this_thread_id();

    //                 loop {
    //                     qemu_log!("Hi thread #{}", id);
    //                     noct_sched::sleep(core::time::Duration::from_millis((id * 40) as _));
    //                 }
    //             },
    //             noct_sched::KERNEL_THREAD_DEFAULT_STACK_SIZE,
    //             noct_sched::thread::ThreadPriority::Low,
    //             noct_sched::thread::ThreadFlags::empty(),
    //             &[]
    //         );
    //     }
    // }

    // loop {}

    noct_pci::scan();

    for i in noct_pci::devices().iter() {
        qemu_log!(
            "[{}.{}.{}]: ({}:{}): {:04x}:{:04x}",
            i.bus,
            i.slot,
            i.function,
            i.class,
            i.subclass,
            i.vendor,
            i.device
        );
    }

    {
        // XXX: Maybe use noct_spec::KERNEL_BASE to scan SMBIOS without mapping?
        // Kernel base always maps zero.
        noct_mem::paging::with_mapping_cx(0, 0, 0x10_0000, PageFlags::Present | PageFlags::CacheDisable, || {
            qemu_log!("Scanning SMBIOS...");

            if let Some(smbios) = noct_smbios::find_smbios() {
                qemu_log!("Found SMBIOS!");

                let values = smbios.scan();

                for i in values {
                    qemu_log!("{i:#?}");
                }
            }
        });
    }

    noct_ps2::init();

    noct_ata::init();
    noct_ahci::init()
        .inspect_err(|e| {
            qemu_log!("Failed to init AHCI: {e:?}");
        })
        .ok();

    noct_audio::init();

    if let Err(error) = noct_ac97::init() {
        qemu_log!("AC'97 initialization failed: {error:?}");
    }

    if let Err(error) = noct_intel_hda::init() {
        qemu_log!("Intel HDA initialization failed: {error:?}");
    }

    for (idx, disk) in noct_diskman::disk_list().iter().enumerate() {
        qemu_log!(
            "#{}: id={}, name={}, type={:?}, capacity={} blocks {} bytes each, is_partition={}",
            idx,
            disk.id,
            disk.name,
            disk.drive_type,
            disk.capacity.unwrap(),
            disk.block_size.unwrap(),
            disk.is_partition
        );
    }

    // noct_fsman::store::register_filesystem(Box::new(noct_fsman::nullfs::NullFilesystem));
    noct_fsman::store::register_filesystem(Box::new(noct_iso9660::ISO9660Filesystem));
    noct_fsman::store::register_filesystem(Box::new(noct_fatfs::FAT32Filesystem));
    noct_fsman::store::register_filesystem(Box::new(noct_tarfs::TarFilesystem));
    // noct_fsman::store::register_filesystem(Box::new(noct_fsman::debugfs::DebugFilesystem));

    for i in boot_info.module_tags() {
        if i.cmdline().map(|x| x == "ramdisk").unwrap_or(false) {
            qemu_log!(
                "Would make disk from module: {:X} - {:X} ({:?})",
                i.start_address(),
                i.end_address(),
                i.cmdline()
            );

            let disk = MemoryDisk::raw_virtual(
                (i.start_address() as usize + noct_spec::KERNEL_BASE) as _,
                i.module_size() as _,
            );

            qemu_log!("Result: {:?}", noct_diskman::register_drive(Box::new(disk)));
        }
    }

    noct_fsman::probe();

    {
        let (rows, cols) = {
            let bind = noct_video::CURRENT_VIDEO_MODE.lock();
            let display_size = bind.as_ref().unwrap().resolution();

            (
                display_size.height / noct_tty::CELL_HEIGHT,
                display_size.width / noct_tty::CELL_WIDTH,
            )
        };

        noct_tty::init(rows, cols);

        // Start the input dispatcher.
        // Keyboard IRQs only enqueue raw events.
        // This thread is responsible for locking process resources and waking readers.
        noct_input_dispatcher::init();

        qemu_log!("TTY initialized with {} rows and {} columns", rows, cols);

        tty_println!("\x1b[33mNocturneOS {}\x1b[0m", env!("CARGO_PKG_VERSION"));
    }

    syscalls::init();

    // {
    //     let (data, time) = noct_tools::measure_time_timer(|| noct_fs::read_file("ata0:/message.txt"));

    //     qemu_log!("Time: {} ms", time);

    //     match data {
    //         Ok(data) => {
    //             let s = str::from_utf8(&data).unwrap();

    //             qemu_log!("Data: {s:?}");
    //         }
    //         Err(e) => {
    //             qemu_log!("Error: {e:?}");
    //         }
    //     }
    // }

    qemu_log!("{:?}", noct_sysinfo::info().kernel_cmdline);

    {
        let root_dir = noct_sysinfo::info()
            .kernel_cmdline
            .clone()
            .unwrap()
            .find("root")
            .flatten()
            .unwrap_or("mem0:/");

        noct_sched::this_process().chdir(root_dir);
    }

    {
        let init_bin = noct_sysinfo::info()
            .kernel_cmdline
            .clone()
            .unwrap()
            .find("exec")
            .flatten()
            .expect("The `exec` kernel parameter is missing or invalid - it's required for init!");

        match noct_elfloader::spawn(init_bin, &[init_bin]) {
            Ok(handle) => {
                qemu_log!("Started process {}", handle.pid);

                let code = handle.wait();

                qemu_log!("Process exited with code: {code:?}");
                qemu_log!("icode = {:?}", code.map(|x| x as isize));

                tty_println!("Process exited: {:?}", code.map(|x| x as isize).unwrap());
            }
            Err(e @ LoadError::System(Error::NotFound)) => {
                tty_println!(
                    "\x1b[31mThe `exec` kernel parameter is invalid - it's required for init!. Error: {e:?}"
                );
                tty_println!("System halted.");
            }
            Err(e) => {
                qemu_log!("Failed to spawn process: {e:?}");
            }
        }
    }

    qemu_log!("It works!");

    loop {
        arch::halt();
    }
}

#[panic_handler]
fn __panic_handler(info: &PanicInfo) -> ! {
    noct_interrupts::cpu::disable_interrupts();

    if let Some(loc) = info.location() {
        qemu_log!(
            "Kernel panicked at {}:{}:{}: {:#?}",
            loc.file(),
            loc.line(),
            loc.column(),
            info.message()
        );
    } else {
        qemu_log!("Kernel panicked: {:?}", info.message());
    }

    if noct_sched::is_intiialized() {
        let proc = noct_sched::this_process().id;

        if proc == 0 {
            unsafe { unwind::backtrace() };
        } else {
            qemu_log!("Cannot backtrace user threads");

            noct_sched::thread_exit();
        }
    }

    arch::halt_forever()
}
