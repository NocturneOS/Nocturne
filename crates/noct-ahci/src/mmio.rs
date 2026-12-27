use core::{alloc::Layout, mem::size_of, ptr::NonNull};

use noct_mem::paging::{MappingContext, PageFlags};

// TODO: Move them to the separate crate like `noct-dma` or `noct-mmio`?

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioError {
    Empty,
    InvalidSize,
    AllocationFailed,
}

/// A cache-disabled mapping of a physical MMIO range.
pub struct MmioRegion {
    allocation_ptr: NonNull<u8>,
    data_ptr: NonNull<u8>,
    layout: Layout,
    mapping: Option<MappingContext>,
    len: usize,
}

impl MmioRegion {
    pub fn map(physical_address: usize, byte_count: usize) -> Result<Self, MmioError> {
        if byte_count == 0 {
            return Err(MmioError::Empty);
        }

        let page_size = noct_mem::get_page_size();
        let page_offset = physical_address & (page_size - 1);
        let mapped_len = page_offset
            .checked_add(byte_count)
            .and_then(|len| len.checked_next_multiple_of(page_size))
            .ok_or(MmioError::InvalidSize)?;
        let physical_page = noct_tools::align_down(physical_address, page_size);

        let layout =
            Layout::from_size_align(mapped_len, page_size).map_err(|_| MmioError::InvalidSize)?;

        // SAFETY: The layout has non-zero page-aligned size. This reserves a
        // virtual range without mapping physical pages into it.
        let allocation_ptr = NonNull::new(unsafe { noct_mem::heap::allocate_no_map(layout) })
            .ok_or(MmioError::AllocationFailed)?;

        // IMPORTANT: Disable cache to guarantee write/read is completed (with volatile writes/reads)
        let flags = PageFlags::Present | PageFlags::Writeable | PageFlags::CacheDisable;
        let mapping = MappingContext::map(
            physical_page,
            allocation_ptr.as_ptr().addr(),
            mapped_len,
            flags,
        );

        let data_ptr = unsafe { NonNull::new_unchecked(allocation_ptr.as_ptr().add(page_offset)) };

        Ok(Self {
            allocation_ptr,
            data_ptr,
            layout,
            mapping: Some(mapping),
            len: byte_count,
        })
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn read32(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4));
        assert!(
            offset
                .checked_add(size_of::<u32>())
                .is_some_and(|end| end <= self.len)
        );

        unsafe { (self.data_ptr.as_ptr().add(offset) as *const u32).read_volatile() }
    }

    pub fn write32(&self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4));
        assert!(
            offset
                .checked_add(size_of::<u32>())
                .is_some_and(|end| end <= self.len)
        );

        unsafe { (self.data_ptr.as_ptr().add(offset) as *mut u32).write_volatile(value) };
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        // IMPORTANT: Unmap pages first.
        drop(self.mapping.take());

        // Then dealloc virtual memory block.
        unsafe { alloc::alloc::dealloc(self.allocation_ptr.as_ptr(), self.layout) };
    }
}
