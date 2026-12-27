//! DMA memory and PRDT helpers.

use core::{
    alloc::Layout,
    mem::{offset_of, size_of},
    ptr::NonNull,
};

use noct_mem::paging::PageFlags;

use crate::hba::{
    COMMAND_LIST_ENTRY_COUNT, COMMAND_TABLE_PRDT_ENTRY_COUNT, CommandHeader, CommandTable,
    PRDT_MAX_BYTE_COUNT, PortMemory, PrdtEntry,
};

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

/// Per-port DMA memory containing the command list, FIS receive area and command tables.
pub struct PortDmaMemory {
    memory: DmaMemory,
}

impl PortDmaMemory {
    pub fn new() -> Result<Self, DmaError> {
        Ok(Self {
            memory: DmaMemory::zeroed(size_of::<PortMemory>())?,
        })
    }

    pub fn memory(&self) -> &DmaMemory {
        &self.memory
    }

    pub fn as_ptr(&self) -> *const PortMemory {
        self.memory.as_ptr().cast()
    }

    pub fn as_mut_ptr(&mut self) -> *mut PortMemory {
        self.memory.as_mut_ptr().cast()
    }

    pub const fn command_list_physical(&self) -> usize {
        self.memory.physical_address() + offset_of!(PortMemory, command_list)
    }

    pub const fn fis_physical(&self) -> usize {
        self.memory.physical_address() + offset_of!(PortMemory, fis_receive_area)
    }

    pub fn command_table_physical(&self, index: usize) -> Option<usize> {
        if index >= COMMAND_LIST_ENTRY_COUNT {
            return None;
        }

        Some(
            self.memory.physical_address()
                + offset_of!(PortMemory, command_tables)
                + index * size_of::<CommandTable>(),
        )
    }
}

/// Fills a command table's PRDT and updates the command header's PRDT length.
pub fn fill_prdt(
    header: &mut CommandHeader,
    table: &mut CommandTable,
    buffer: &DmaMemory,
    offset: usize,
    byte_count: usize,
) -> Result<(), DmaError> {
    if byte_count == 0 {
        return Err(DmaError::InvalidLength);
    }

    let end = offset
        .checked_add(byte_count)
        .ok_or(DmaError::OutOfBounds)?;

    if end > buffer.len() {
        return Err(DmaError::OutOfBounds);
    }

    let max_entry_count = PRDT_MAX_BYTE_COUNT as usize;
    let entry_count = byte_count.div_ceil(max_entry_count);

    if entry_count > COMMAND_TABLE_PRDT_ENTRY_COUNT {
        return Err(DmaError::TooManyPrdtEntries);
    }

    table.prdt_entry.fill(PrdtEntry::default());

    let mut remaining = byte_count;
    let mut current_offset = offset;
    let mut filled = 0;

    while remaining > 0 {
        let chunk = remaining.min(max_entry_count);
        let chunk_u32 = chunk as u32;

        let entry = &mut table.prdt_entry[filled];
        entry.set_buffer_address(
            buffer
                .physical_at(current_offset)
                .ok_or(DmaError::OutOfBounds)? as u64,
        );
        entry.dbc.set_byte_count(chunk_u32);

        filled += 1;
        current_offset += chunk;
        remaining -= chunk;
    }

    // Last entry - tell that it was hit by sending an interrupt
    table.prdt_entry[filled - 1]
        .dbc
        .set_interrupt_on_completion(true);
    header.prdtl = filled as u16;

    Ok(())
}
