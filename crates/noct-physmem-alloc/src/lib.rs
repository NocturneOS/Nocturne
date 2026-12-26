#![no_std]

/// Physical memory manager
///
/// Kernel memory layout:
/// C000_0000: BIOS zone
/// C010_0000: Kernel itself
/// C010_0000 + KERNEL_SIZE: Physical memory bitmap
use core::{
    ops::Range,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering},
};

use multiboot2::BootInformation;
use noct_logger::qemu_log;
use noct_spec::{WORD_SIZE, WORD_SIZE_BITS};
use noct_tools::{interrupt_locker::InterruptLocker, without_interrupts::without_interrupts};

// FIXME: Temporal
const PAGE_SIZE: usize = 0x1000;

// static mut BITMAP_START_VIRT: usize = 0x0;

// static PAGES_USED: AtomicUsize = AtomicUsize::new(0);

static GLOBAL_PAGE_ALLOCATOR: PageAllocator = PageAllocator::new();

struct PageAllocator {
    bitmap_start: AtomicPtr<usize>,
    pages_used: AtomicUsize,

    /// In machine word item count (`usize`).
    bitmap_length: AtomicUsize,

    // Stores a minimal possible bitmap index (`bitmap[n]`) of the next page
    next_free_hint: AtomicUsize,
}

impl PageAllocator {
    pub const fn new() -> Self {
        Self {
            bitmap_start: AtomicPtr::new(core::ptr::null_mut()),
            pages_used: AtomicUsize::new(0),

            bitmap_length: AtomicUsize::new(0),

            next_free_hint: AtomicUsize::new(0),
        }
    }

    fn bitmap(&self) -> &'static [usize] {
        let rawptr = self.bitmap_start.load(Ordering::Relaxed);
        let bitmap_length = self.bitmap_length.load(Ordering::Relaxed);

        unsafe { core::slice::from_raw_parts(rawptr, bitmap_length) }
    }

    fn bitmap_mut(&self) -> &'static mut [usize] {
        let rawptr = self.bitmap_start.load(Ordering::Relaxed);
        let bitmap_length = self.bitmap_length.load(Ordering::Relaxed);

        unsafe { core::slice::from_raw_parts_mut(rawptr, bitmap_length) }
    }

    pub fn get_bitmap_range(&self) -> Range<usize> {
        let range = self.bitmap().as_ptr_range();

        Range::from(range.start as usize..range.end as usize)
    }

    #[inline]
    fn addr_to_indices(address: usize) -> (usize, usize) {
        assert!(address.is_multiple_of(PAGE_SIZE));

        let idx = address / (PAGE_SIZE * WORD_SIZE_BITS);
        let bitidx = (address / PAGE_SIZE) % WORD_SIZE_BITS;

        (idx, bitidx)
    }

    #[inline]
    fn indices_to_addr(index: usize, bit_index: usize) -> usize {
        assert!(bit_index < WORD_SIZE_BITS);

        ((index * WORD_SIZE_BITS) + bit_index) * PAGE_SIZE
    }

    // fn is_used(&self, address: usize) -> bool {
    //     let (idx, bitidx) = Self::addr_to_indices(address);

    //     let result = without_interrupts(|| self.bitmap()[idx] & (1 << bitidx) != 0);

    //     result
    // }

    /// Mark one page at `address` used or free.
    fn mark_page(&self, address: usize, is_used: bool) {
        let (idx, bitidx) = Self::addr_to_indices(address);

        without_interrupts(|| {
            let data = self.bitmap()[idx];
            let was_used = (self.bitmap_mut()[idx] & (1 << bitidx)) != 0;

            if is_used {
                self.bitmap_mut()[idx] = data | (1 << bitidx);

                if !was_used {
                    self.pages_used.fetch_add(1, Ordering::Release);
                }
            } else {
                self.bitmap_mut()[idx] = data & !(1 << bitidx);

                if was_used {
                    self.pages_used.fetch_sub(1, Ordering::Release);
                }
            }
        });
    }

    /// Finds first free page
    /// Returns an address in physical memory of free page
    fn first_free_page(&self) -> Option<usize> {
        without_interrupts(|| {
            let bitmap = self.bitmap();
            let start_hint = self
                .next_free_hint
                .load(Ordering::Relaxed)
                .min(bitmap.len());

            for (n, word) in bitmap.iter().enumerate().skip(start_hint) {
                if *word == usize::MAX {
                    continue;
                }

                // `trailing_zeros` show the next bit index that is 1.
                // This is why `word` is inverted - it points to the first zero index in the word.
                let bit = (!*word).trailing_zeros() as usize;

                return Some(Self::indices_to_addr(n, bit));
            }

            // No free words left, avoid rescanning the whole bitmap.
            // Frees will lower the hint again.
            self.next_free_hint.store(bitmap.len(), Ordering::Release);

            None
        })
    }

    /// Finds first cluster of free pages.
    /// Returns an address in physical memory of free cluster
    fn first_free_cluster(&self, cluster_size: usize) -> Option<usize> {
        if cluster_size == 0 {
            return None;
        }

        let il = InterruptLocker::lock();

        let bitmap = self.bitmap();
        let start_hint = self
            .next_free_hint
            .load(Ordering::Relaxed)
            .min(bitmap.len());

        let mut run_start = 0usize;
        let mut run_len = 0usize;

        for (word_index, word) in bitmap.iter().enumerate().skip(start_hint) {
            let free = !*word;

            if free == 0 {
                run_len = 0;
                continue;
            }

            let mut pos = 0usize;

            while pos < WORD_SIZE_BITS {
                let shifted = free >> pos;

                if shifted == 0 {
                    break;
                }

                let start_in_word = pos + shifted.trailing_zeros() as usize;
                let run_in_word = (!(free >> start_in_word)).trailing_zeros() as usize;
                let global_start = word_index * WORD_SIZE_BITS + start_in_word;

                if start_in_word == 0 && run_len > 0 && run_start + run_len == global_start {
                    run_len += run_in_word;
                } else {
                    run_start = global_start;
                    run_len = run_in_word;
                }

                if run_len >= cluster_size {
                    let (index, bit_index) =
                        (run_start / WORD_SIZE_BITS, run_start % WORD_SIZE_BITS);

                    drop(il);

                    return Some(Self::indices_to_addr(index, bit_index));
                }

                pos = start_in_word + run_in_word;
            }

            // A run continues into the next word only if the top bit is free.
            if (free >> (WORD_SIZE_BITS - 1)) & 1 == 0 {
                run_len = 0;
            }
        }

        drop(il);

        None
    }

    fn update_next_hint(&self, free_addr: usize) {
        let hint_index = self.next_free_hint.load(Ordering::Acquire);
        let this_index = Self::addr_to_indices(free_addr).0;

        self.next_free_hint
            .store(hint_index.min(this_index), Ordering::Release);
    }

    fn advance_next_hint_from(&self, start: usize) {
        let bitmap = self.bitmap();
        let mut index = start.min(bitmap.len());

        while index < bitmap.len() && bitmap[index] == usize::MAX {
            index += 1;
        }

        self.next_free_hint.store(index, Ordering::Release);
    }

    /// Allocate one page of physical memory.
    /// Returns an address in physical memory, guaranteed to be pagesize-aligned.
    /// Returns None if no free pages available.
    pub fn allocate_one(&self) -> Option<usize> {
        without_interrupts(|| {
            let start_hint = self.next_free_hint.load(Ordering::Relaxed);
            let first_free = self.first_free_page()?;

            // NOTE: Do not remove `without_interrupts` here, some changes
            // can happen between `self.first_free_page` and `self.mark_page`

            self.mark_page(first_free, true);
            self.advance_next_hint_from(start_hint);

            Some(first_free)
        })
    }

    /// Allocate one page of physical memory.
    /// Returns an address in physical memory, guaranteed to be pagesize-aligned.
    /// Returns None if no free pages available or requested size is 0.
    pub fn allocate_bulk(&self, page_count: usize) -> Option<usize> {
        if page_count == 0 {
            return None;
        }

        without_interrupts(|| {
            let start_hint = self.next_free_hint.load(Ordering::Relaxed);
            let first_free = self.first_free_cluster(page_count)?;

            for i in 0..page_count {
                let addr = first_free + (i * PAGE_SIZE);

                self.mark_page(addr, true);
            }

            self.advance_next_hint_from(start_hint);

            Some(first_free)
        })
    }

    #[inline]
    pub fn free_one(&self, address: usize) {
        without_interrupts(|| {
            self.update_next_hint(address);

            self.mark_page(address, false);
        })
    }

    pub fn free_bulk(&self, address: usize, page_count: usize) {
        without_interrupts(|| {
            self.update_next_hint(address);

            for i in 0..page_count {
                self.mark_page(address + (i * PAGE_SIZE), false);
            }
        });
    }

    pub fn used_page_count(&self) -> usize {
        self.pages_used.load(Ordering::Relaxed)
    }

    pub fn total_page_count(&self) -> usize {
        noct_sysinfo::info().physical_memory_pages.unwrap()
    }

    pub fn init(&self, boot: &BootInformation) {
        let (kernel_area_end, bitmap_size, managed_pages) = {
            let info = noct_sysinfo::info();

            (
                info.kernel_area_end,
                info.physical_memory_bitmap_size.unwrap(),
                info.physical_memory_pages.unwrap(),
            )
        };

        let managed_memory_end = managed_pages * PAGE_SIZE;

        let bitmap_start_virt = kernel_area_end.next_multiple_of(PAGE_SIZE);
        self.bitmap_start
            .store(bitmap_start_virt as *mut usize, Ordering::Relaxed);

        qemu_log!("BITMAP START AT: {:x?}", bitmap_start_virt);

        // Calculate bitmap length in usize items;
        assert!(bitmap_size.is_multiple_of(WORD_SIZE));

        self.bitmap_length
            .store(bitmap_size / WORD_SIZE, Ordering::Relaxed);

        // Start with all pages reserved.
        // Available regions from the memory map will be freed below.
        self.bitmap_mut().fill(usize::MAX);

        self.pages_used.store(managed_pages, Ordering::Relaxed);

        qemu_log!("Bitmap size: {} bytes", self.bitmap().len() * WORD_SIZE);
        qemu_log!("Bitmap length: {}", self.bitmap().len());

        let start = self.bitmap().as_ptr_range().start.addr();
        let end = self.bitmap().as_ptr_range().end.addr();

        qemu_log!("Bitmap: [{:#x?} - {:#x?}]", start, end);
        qemu_log!("Managed pages: {}", managed_pages);

        // Mark only fully available pages as free.
        if let Some(memory_map) = boot.memory_map_tag() {
            for area in memory_map
                .memory_areas()
                .iter()
                .filter(|x| x.typ() == multiboot2::MemoryAreaType::Available)
            {
                let start = (area.start_address() as usize).next_multiple_of(PAGE_SIZE);
                let end =
                    ((area.end_address() as usize) & !(PAGE_SIZE - 1)).min(managed_memory_end);

                if start >= end {
                    continue;
                }

                for page in (start..end).step_by(PAGE_SIZE) {
                    self.mark_page(page, false);
                }
            }
        }

        // Reserve the kernel, modules, and boot information area.
        let kernel_area_phys = (kernel_area_end - noct_spec::KERNEL_BASE)
            .next_multiple_of(PAGE_SIZE)
            .min(managed_memory_end);

        for page in (0..kernel_area_phys).step_by(PAGE_SIZE) {
            self.mark_page(page, true);
        }

        // Reserve the bitmap itself.
        let bitmap_start_phys =
            self.bitmap_start.load(Ordering::Relaxed).addr() - noct_spec::KERNEL_BASE;
        let bitmap_end_phys = (bitmap_start_phys + bitmap_size)
            .next_multiple_of(PAGE_SIZE)
            .min(managed_memory_end);

        if bitmap_start_phys < bitmap_end_phys {
            for page in (bitmap_start_phys..bitmap_end_phys).step_by(PAGE_SIZE) {
                self.mark_page(page, true);
            }
        }

        qemu_log!(
            "Reserved kernel area: 0 - {:#x?}; bitmap: {:#x?} - {:#x?}",
            kernel_area_phys,
            bitmap_start_phys,
            bitmap_end_phys
        );

        self.advance_next_hint_from(0);
    }
}

pub fn allocate_one() -> Option<usize> {
    GLOBAL_PAGE_ALLOCATOR.allocate_one()
}

pub fn allocate_bulk(count: usize) -> Option<usize> {
    GLOBAL_PAGE_ALLOCATOR.allocate_bulk(count)
}

pub fn free_one(addr: usize) {
    GLOBAL_PAGE_ALLOCATOR.free_one(addr)
}

pub fn free_bulk(addr: usize, count: usize) {
    GLOBAL_PAGE_ALLOCATOR.free_bulk(addr, count)
}

pub fn get_bitmap_range() -> Range<usize> {
    GLOBAL_PAGE_ALLOCATOR.get_bitmap_range()
}

pub fn total_page_count() -> usize {
    GLOBAL_PAGE_ALLOCATOR.total_page_count()
}

pub fn used_page_count() -> usize {
    GLOBAL_PAGE_ALLOCATOR.used_page_count()
}

pub fn free_page_count() -> usize {
    total_page_count().saturating_sub(used_page_count())
}

pub fn init(boot: &BootInformation) {
    GLOBAL_PAGE_ALLOCATOR.init(boot);
}
