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
use noct_sync::irqsafe::IrqSafeMutex;

use noct_cpu::PAGE_SIZE;

static GLOBAL_PAGE_ALLOCATOR: IrqSafeMutex<PageAllocator> = IrqSafeMutex::new(PageAllocator::new());

struct PageAllocator {
    state: PageAllocatorState,
}

impl PageAllocator {
    pub const fn new() -> Self {
        Self {
            state: PageAllocatorState::new(),
        }
    }
}

struct PageAllocatorState {
    bitmap_start: AtomicPtr<usize>,
    pages_used: AtomicUsize,

    total_pages: AtomicUsize,

    /// In machine word item count (`usize`).
    bitmap_length: AtomicUsize,

    // Stores a minimal possible bitmap index (`bitmap[n]`) of the next page
    next_free_hint: AtomicUsize,
}

impl PageAllocatorState {
    pub const fn new() -> Self {
        Self {
            bitmap_start: AtomicPtr::new(core::ptr::null_mut()),
            pages_used: AtomicUsize::new(0),

            total_pages: AtomicUsize::new(0),

            bitmap_length: AtomicUsize::new(0),

            next_free_hint: AtomicUsize::new(0),
        }
    }

    fn bitmap(&self) -> &[usize] {
        let rawptr = self.bitmap_start.load(Ordering::Relaxed);
        let bitmap_length = self.bitmap_length.load(Ordering::Relaxed);

        unsafe { core::slice::from_raw_parts(rawptr, bitmap_length) }
    }

    fn bitmap_mut(&self) -> &mut [usize] {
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
        debug_assert!(address.is_multiple_of(PAGE_SIZE));

        let idx = address / (PAGE_SIZE * WORD_SIZE_BITS);
        let bitidx = (address / PAGE_SIZE) % WORD_SIZE_BITS;

        (idx, bitidx)
    }

    #[inline]
    fn indices_to_addr(index: usize, bit_index: usize) -> usize {
        debug_assert!(bit_index < WORD_SIZE_BITS);

        ((index * WORD_SIZE_BITS) + bit_index) * PAGE_SIZE
    }

    /// Mark one page at `address` used or free.
    fn mark_page(&self, address: usize, is_used: bool) {
        let (idx, bitidx) = Self::addr_to_indices(address);

        let data = &mut self.bitmap_mut()[idx];
        let was_used = (*data & (1 << bitidx)) != 0;

        if is_used {
            *data |= 1 << bitidx;

            if !was_used {
                self.pages_used.fetch_add(1, Ordering::Release);
            }
        } else {
            *data &= !(1 << bitidx);

            if was_used {
                self.pages_used.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Finds first free page
    /// Returns an address in physical memory of free page
    fn first_free_page(&self) -> Option<usize> {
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
    }

    /// Finds first cluster of free pages.
    /// Returns an address in physical memory of free cluster
    fn first_free_cluster(&self, cluster_size: usize) -> Option<usize> {
        if cluster_size == 0 {
            return None;
        }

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

                    return Some(Self::indices_to_addr(index, bit_index));
                }

                pos = start_in_word + run_in_word;
            }

            // A run continues into the next word only if the top bit is free.
            if (free >> (WORD_SIZE_BITS - 1)) & 1 == 0 {
                run_len = 0;
            }
        }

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
        let start_hint = self.next_free_hint.load(Ordering::Relaxed);
        let first_free = self.first_free_page()?;

        self.mark_page(first_free, true);
        self.advance_next_hint_from(start_hint);

        Some(first_free)
    }

    /// Allocate one page of physical memory.
    /// Returns an address in physical memory, guaranteed to be pagesize-aligned.
    /// Returns None if no free pages available or requested size is 0.
    pub fn allocate_bulk(&self, page_count: usize) -> Option<usize> {
        if page_count == 0 {
            return None;
        }

        let start_hint = self.next_free_hint.load(Ordering::Relaxed);
        let first_free = self.first_free_cluster(page_count)?;

        for i in 0..page_count {
            let addr = first_free + (i * PAGE_SIZE);

            self.mark_page(addr, true);
        }

        self.advance_next_hint_from(start_hint);

        Some(first_free)
    }

    #[inline]
    pub fn free_one(&self, address: usize) {
        self.update_next_hint(address);

        self.mark_page(address, false);
    }

    pub fn free_bulk(&self, address: usize, page_count: usize) {
        self.update_next_hint(address);

        for i in 0..page_count {
            self.mark_page(address + (i * PAGE_SIZE), false);
        }
    }

    pub fn used_page_count(&self) -> usize {
        self.pages_used.load(Ordering::Relaxed)
    }

    pub fn total_page_count(&self) -> usize {
        self.total_pages.load(Ordering::Relaxed)
    }

    pub fn free_page_count(&self) -> usize {
        self.total_page_count() - self.used_page_count()
    }

    pub fn init(&self, boot: &BootInformation) -> InitSummary {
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

        self.total_pages.store(managed_pages, Ordering::Relaxed);

        // Start with all pages reserved.
        // Available regions from the memory map will be freed below.
        self.bitmap_mut().fill(usize::MAX);

        self.pages_used.store(managed_pages, Ordering::Relaxed);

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

        // qemu_log!(
        //     "Reserved kernel area: 0 - {:#x?}; bitmap: {:#x?} - {:#x?}",
        //     kernel_area_phys,
        //     bitmap_start_phys,
        //     bitmap_end_phys
        // );

        self.advance_next_hint_from(0);

        let bitmap_start = self.bitmap().as_ptr_range().start.addr();
        let bitmap_end = self.bitmap().as_ptr_range().end.addr();
        let bitmap_length = self.bitmap().len();
        let bitmap_size = bitmap_length * WORD_SIZE;

        InitSummary {
            bitmap_start,
            bitmap_end,
            bitmap_size,
            bitmap_len: bitmap_length,
            managed_pages,
            kernel_area_phys,
            bitmap_start_phys,
            bitmap_end_phys,
        }
    }
}

struct InitSummary {
    bitmap_start: usize,
    bitmap_end: usize,
    bitmap_size: usize,
    bitmap_len: usize,
    managed_pages: usize,
    kernel_area_phys: usize,
    bitmap_start_phys: usize,
    bitmap_end_phys: usize,
}

pub fn allocate_one() -> Option<usize> {
    GLOBAL_PAGE_ALLOCATOR.lock().state.allocate_one()
}

pub fn allocate_bulk(count: usize) -> Option<usize> {
    GLOBAL_PAGE_ALLOCATOR.lock().state.allocate_bulk(count)
}

pub fn free_one(addr: usize) {
    GLOBAL_PAGE_ALLOCATOR.lock().state.free_one(addr)
}

pub fn free_bulk(addr: usize, count: usize) {
    GLOBAL_PAGE_ALLOCATOR.lock().state.free_bulk(addr, count)
}

pub fn get_bitmap_range() -> Range<usize> {
    GLOBAL_PAGE_ALLOCATOR.lock().state.get_bitmap_range()
}

pub fn total_page_count() -> usize {
    GLOBAL_PAGE_ALLOCATOR.lock().state.total_page_count()
}

pub fn used_page_count() -> usize {
    GLOBAL_PAGE_ALLOCATOR.lock().state.used_page_count()
}

#[inline]
pub fn free_page_count() -> usize {
    GLOBAL_PAGE_ALLOCATOR.lock().state.free_page_count()
}

pub fn init(boot: &BootInformation) {
    let summary = GLOBAL_PAGE_ALLOCATOR.lock().state.init(boot);

    qemu_log!("Bitmap: {:#x?} - {:#x?}", summary.bitmap_start, summary.bitmap_end);
    qemu_log!("Bitmap (phys): {:#x?} - {:#x?}", summary.bitmap_start_phys, summary.bitmap_end_phys);
    qemu_log!("Bitmap size: {} (length: {})", summary.bitmap_size, summary.bitmap_len);
    qemu_log!("Managed page count: {}", summary.managed_pages);
    qemu_log!("Kernel area: {:#x?}", summary.kernel_area_phys);
}
