//! DMA memory and PRDT helpers.

use core::{
    alloc::Layout,
    mem::{offset_of, size_of},
    ptr::NonNull,
};

use noct_dma::{DmaError, DmaMemory};
use noct_mem::paging::PageFlags;

use crate::hba::{
    COMMAND_LIST_ENTRY_COUNT, COMMAND_TABLE_PRDT_ENTRY_COUNT, CommandHeader, CommandTable,
    PRDT_MAX_BYTE_COUNT, PortMemory, PrdtEntry,
};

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
