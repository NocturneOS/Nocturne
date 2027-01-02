#![no_std]

use core::{alloc::Layout, ptr::NonNull};

use noct_mem::paging::PageFlags;

extern crate alloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// Caller supplied zero bytes
    InvalidLength,
    /// Obvious
    SizeCalculationOverflow,
    InvalidLayout,
    AllocationFailed,
    OutOfBounds,
    TooManyPrdtEntries,
}

/// A physically contiguous DMA allocation.
pub struct DmaMemory {
    ptr: usize,
    layout: Layout,
    phys: usize,
    len: usize,
}

impl DmaMemory {
    pub fn zeroed(len: usize) -> Result<Self, DmaError> {
        if len == 0 {
            return Err(DmaError::InvalidLength);
        }

        let page_size = noct_mem::get_page_size();
        let mapped_len = len
            .checked_next_multiple_of(page_size)
            .ok_or(DmaError::SizeCalculationOverflow)?;
        let layout =
            Layout::from_size_align(mapped_len, page_size).map_err(|_| DmaError::InvalidLayout)?;
        let page_count = mapped_len / page_size;

        let ptr = NonNull::new(unsafe { noct_mem::heap::allocate_no_map(layout) })
            .ok_or(DmaError::AllocationFailed)?;
        let ptr = ptr.as_ptr().addr();

        let Some(phys) = noct_physmem_alloc::allocate_bulk(page_count) else {
            // Dealloc allocated ptr because of `allocate_no_map`
            unsafe { alloc::alloc::dealloc(ptr as *mut u8, layout) };

            return Err(DmaError::AllocationFailed);
        };

        // Disable caching as in `mmio.rs` - bytes should be guarateedly copied into the DMA.
        let flags = PageFlags::Present | PageFlags::Writeable | PageFlags::CacheDisable;
        noct_mem::paging::map_pages(phys, ptr, mapped_len, flags);

        // SAFETY: The whole page-aligned range is now mapped and writeable.
        unsafe { (ptr as *mut u8).write_bytes(0, mapped_len) };

        Ok(Self {
            ptr,
            layout,
            phys,
            len,
        })
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn physical_address(&self) -> usize {
        self.phys
    }

    pub fn physical_at(&self, offset: usize) -> Option<usize> {
        if offset >= self.len {
            return None;
        }

        self.phys.checked_add(offset)
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.ptr as *const u8
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr as *mut u8
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: The allocation is valid for `self.len` bytes.
        unsafe { core::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: The allocation is valid for `self.len` bytes.
        unsafe { core::slice::from_raw_parts_mut(self.ptr as *mut u8, self.len) }
    }
}

impl Drop for DmaMemory {
    fn drop(&mut self) {
        // SAFETY: The pointer and layout come from `allocate_no_map` above.
        unsafe { alloc::alloc::dealloc(self.ptr as *mut u8, self.layout) };
    }
}
