#![no_std]

/// Physical memory manager
/// 
/// Kernel memory layout:
/// C000_0000: BIOS zone
/// C010_0000: Kernel itself
/// C010_0000 + KERNEL_SIZE: Physical memory bitmap

use core::{
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

use multiboot2::BootInformation;
use noct_logger::qemu_log;
use noct_spec::{WORD_SIZE, WORD_SIZE_BITS};
use noct_tools::{interrupt_locker::InterruptLocker, without_interrupts::without_interrupts};

// unsafe extern "C" {
//     static IMAGE_VIRT_END: *const ();
//     static IMAGE_PHYS_END: *const ();
// }

static mut BITMAP_START_VIRT: usize = 0x0;

static PAGES_USED: AtomicUsize = AtomicUsize::new(0);

pub fn get_bitmap_range() -> Range<usize> {
    let range = bitmap().as_ptr_range();

    Range::from(range.start as usize..range.end as usize)
}

// FIXME: TEMPORAL!
mod arch {
    pub fn get_page_size() -> usize {
        0x1000
    }
}

fn bitmap() -> &'static [usize] {
    let rawptr = unsafe { BITMAP_START_VIRT } as *const usize;

    // Size - in bytes; Length - in items.
    let size = noct_sysinfo::info().physical_memory_bitmap_size.unwrap();

    assert!(size.is_multiple_of(WORD_SIZE));

    let length = size / WORD_SIZE;

    unsafe { core::slice::from_raw_parts(rawptr, length) }
}

fn bitmap_mut() -> &'static mut [usize] {
    let rawptr = unsafe { BITMAP_START_VIRT } as *mut usize;

    // Size - in bytes; Length - in items.
    let size = noct_sysinfo::info().physical_memory_bitmap_size.unwrap();

    assert!(size.is_multiple_of(WORD_SIZE));

    let length = size / WORD_SIZE;

    unsafe { core::slice::from_raw_parts_mut(rawptr, length) }
}

#[inline]
fn addr_to_indices(address: usize) -> (usize, usize) {
    assert!(address.is_multiple_of(arch::get_page_size()));

    let idx = address / (arch::get_page_size() * WORD_SIZE_BITS);
    let bitidx = (address / arch::get_page_size()) % WORD_SIZE_BITS;

    (idx, bitidx)
}

#[inline]
fn indices_to_addr(index: usize, bit_index: usize) -> usize {
    assert!(bit_index < WORD_SIZE_BITS);

    ((index * WORD_SIZE_BITS) + bit_index) * arch::get_page_size()
}

fn is_used(address: usize) -> bool {
    let (idx, bitidx) = addr_to_indices(address);

    let result = without_interrupts(|| bitmap()[idx] & (1 << bitidx) != 0);

    result
}

/// Mark one page at `address` used or free.
pub fn mark_page(address: usize, is_used: bool) {
    let (idx, bitidx) = addr_to_indices(address);

    without_interrupts(|| {
        let data = bitmap()[idx];
        let was_used = (bitmap_mut()[idx] & (1 << bitidx)) != 0;

        if is_used {
            bitmap_mut()[idx] = data | (1 << bitidx);

            if !was_used {
                PAGES_USED.fetch_add(1, Ordering::Release);
            }
        } else {
            bitmap_mut()[idx] = data & !(1 << bitidx);

            if was_used {
                PAGES_USED.fetch_sub(1, Ordering::Release);
            }
        }
    });
}

/// Finds first free page
/// Returns an address in physical memory of free page
fn first_free_page() -> Option<usize> {
    without_interrupts(|| {
        for (n, i) in bitmap().iter().enumerate() {
            for nb in 0..WORD_SIZE_BITS {
                let element = i & (1 << nb);

                if element == 0 {
                    return Some(indices_to_addr(n, nb));
                }
            }
        }

        None
    })
}

/// Finds first cluster of free pages.
/// Returns an address in physical memory of free cluster
fn first_free_cluster(cluster_size: usize) -> Option<usize> {
    let mut counter = 0usize;
    let mut indices = (0usize, 0usize);
    let mut okay = false;

    let il = InterruptLocker::lock();

    // Now it's getting complex.
    // Introducing counter we ensure that we found a free cluster (counter == cluster_size)
    // With every iteration:
    // - If we found a free page we increment a counter and save starting page indices.
    // - If counter reached the requested size, convert indices to address and return it.
    // - If we found a used page, reset the counter.
    'main_loop: for (n, i) in bitmap().iter().enumerate() {
        for nb in 0..WORD_SIZE_BITS {
            let element = i & (1 << nb);

            if element == 0 {
                if counter == 0 {
                    indices = (n, nb);
                }

                counter += 1;
            } else {
                counter = 0;
            }

            // If we reached the end, break this loop.
            if counter == cluster_size {
                okay = true;
                break 'main_loop;
            }
        }
    }

    drop(il);

    if okay {
        Some(indices_to_addr(indices.0, indices.1))
    } else {
        None
    }
}

/// Allocate one page of physical memory.
/// Returns an address in physical memory, guaranteed to be pagesize-aligned.
pub fn allocate_one() -> Option<usize> {
    without_interrupts(|| {
        let first_free = first_free_page()?;

        mark_page(first_free, true);

        Some(first_free)
    })
}

/// Allocate one page of physical memory.
/// Returns an address in physical memory, guaranteed to be pagesize-aligned.
pub fn allocate_bulk(page_count: usize) -> Option<usize> {
    let il = InterruptLocker::lock();

    let first_free = first_free_cluster(page_count)?;

    for i in 0..page_count {
        let addr = first_free + (i * arch::get_page_size());

        mark_page(addr, true);
    }

    drop(il);

    Some(first_free)
}

#[inline]
pub fn free_one(address: usize) {
    mark_page(address, false);
}

pub fn free_bulk(address: usize, page_count: usize) {
    without_interrupts(|| {
        for i in 0..page_count {
            mark_page(address + (i * arch::get_page_size()), false);
        }
    });
}

pub fn used_page_count() -> usize {
    PAGES_USED.load(Ordering::Relaxed)
}

pub fn total_page_count() -> usize {
    noct_sysinfo::info().physical_memory_pages.unwrap()
}

pub fn init(boot: &BootInformation) {
    let page_size = arch::get_page_size();
    let (kernel_area_end, bitmap_size, managed_pages) = {
        let info = noct_sysinfo::info();

        (
            info.kernel_area_end,
            info.physical_memory_bitmap_size.unwrap(),
            info.physical_memory_pages.unwrap(),
        )
    };

    let managed_memory_end = managed_pages * page_size;

    unsafe {
        BITMAP_START_VIRT = kernel_area_end.next_multiple_of(page_size);
    }

    qemu_log!("BITMAP START AT: {:x?}", unsafe { BITMAP_START_VIRT });

    // Start with all pages reserved.
    // Available regions from the memory map will be freed below.
    bitmap_mut().fill(usize::MAX);
    
    PAGES_USED.store(managed_pages, Ordering::Relaxed);

    qemu_log!("Bitmap size: {} bytes", bitmap().len() * WORD_SIZE);
    qemu_log!("Bitmap length: {}", bitmap().len());

    let start = bitmap().as_ptr_range().start.addr();
    let end = bitmap().as_ptr_range().end.addr();

    qemu_log!("Bitmap: [{:#x?} - {:#x?}]", start, end);
    qemu_log!("Managed pages: {}", managed_pages);

    // Mark only fully available pages as free.
    if let Some(memory_map) = boot.memory_map_tag() {
        for area in memory_map
            .memory_areas()
            .iter()
            .filter(|x| x.typ() == multiboot2::MemoryAreaType::Available)
        {
            let start = (area.start_address() as usize).next_multiple_of(page_size);
            let end = ((area.end_address() as usize) & !(page_size - 1)).min(managed_memory_end);

            if start >= end {
                continue;
            }

            for page in (start..end).step_by(page_size) {
                mark_page(page, false);
            }
        }
    }

    // Reserve the kernel, modules, and boot information area.
    let kernel_area_phys = (kernel_area_end - noct_spec::KERNEL_BASE)
        .next_multiple_of(page_size)
        .min(managed_memory_end);

    for page in (0..kernel_area_phys).step_by(page_size) {
        mark_page(page, true);
    }

    // Reserve the bitmap itself.
    let bitmap_start_phys = unsafe { BITMAP_START_VIRT } - noct_spec::KERNEL_BASE;
    let bitmap_end_phys = (bitmap_start_phys + bitmap_size)
        .next_multiple_of(page_size)
        .min(managed_memory_end);

    if bitmap_start_phys < bitmap_end_phys {
        for page in (bitmap_start_phys..bitmap_end_phys).step_by(page_size) {
            mark_page(page, true);
        }
    }

    qemu_log!(
        "Reserved kernel area: 0 - {:#x?}; bitmap: {:#x?} - {:#x?}",
        kernel_area_phys,
        bitmap_start_phys,
        bitmap_end_phys
    );
}
