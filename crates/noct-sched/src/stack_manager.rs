use core::alloc::Layout;

use noct_spec::{KERNEL_BASE, WORD_SIZE};

use crate::qemu_log;

use noct_mem::{
    addrspace_manager::{AddressSpace, abi::ProcessAbi, page_allocation::PageAllocation},
    paging::{GlobalPagingArchitecture, PageFlags},
};

const STACK_ALIGNMENT: usize = 0x1000;

#[repr(C)]
pub struct ThreadStack {
    pub(super) stack_pointer: usize,
    pub(super) stack_addr: usize,
    pub(super) stack_size: usize,
    pub(super) abi: ProcessAbi,

    pa: Option<PageAllocation>,
}

impl ThreadStack {
    /// Creates a kernel stack (used in kernel threads)
    pub fn new(size: usize) -> Self {
        let page_size = noct_mem::paging::PAGE_SIZE;

        // We need a stack of size: requested_size + one page.
        // That one page will be a guard page, we'll unmap the first page of stack.
        // And when program exceeds the stack pointer, it will cause a Page Fault instead of rewriting data.
        let real_stack_size = size + page_size;

        // Allocate stack.
        let allocation = unsafe {
            alloc::alloc::alloc_zeroed(
                Layout::from_size_align(real_stack_size, STACK_ALIGNMENT)
                    .expect("Stack layout creation failed!"),
            )
        } as *mut usize;

        // And calculate its pointer.
        let pointer = unsafe { allocation.byte_add(real_stack_size) };

        // Unmap the first page.
        noct_mem::paging::unmap_single_page(allocation.addr());

        qemu_log!(
            "Allocated a stack at: {allocation:?} with size: {real_stack_size:#x?} (ptr: {pointer:?})"
        );

        Self {
            stack_pointer: pointer as usize,
            stack_size: size,
            stack_addr: allocation as usize,
            abi: ProcessAbi::default(),

            pa: None,
        }
    }

    pub fn new_user(
        address_space: &mut AddressSpace<GlobalPagingArchitecture>,
        size: usize,
    ) -> Self {
        let page_size = noct_mem::paging::PAGE_SIZE;
        let base_with_guard = address_space
            .alloc_virt_region(size + page_size)
            .expect("failed to allocate user stack virtual region");
        let mapped_base = base_with_guard + page_size; // guard page left unmapped

        // qemu_log!("Map from: {mapped_base:#x} to {:#x}", mapped_base + size);

        let pa = address_space
            .alloc_map_multiple_pages(
                mapped_base,
                size,
                PageFlags::Present | PageFlags::Writeable | PageFlags::Userspace,
            )
            .expect("stack mapping failed");

        Self {
            stack_pointer: mapped_base + size, // top of stack
            stack_addr: mapped_base,
            stack_size: size,
            abi: address_space.abi,

            pa: Some(pa),
        }
    }

    /// Makes a thread stack from raw parts usually given by calling user thread.
    pub fn from_raw_user_parts(
        address_space: &mut AddressSpace<GlobalPagingArchitecture>,
        stack_addr: usize,
        stack_size: usize,
    ) -> Self {
        Self {
            stack_pointer: stack_addr + stack_size,
            stack_addr,
            stack_size,
            abi: address_space.abi,

            pa: None,
        }
    }

    /// Creates a `ThreadStack` from its raw parameters.
    ///
    /// This is used ONLY by kernel to describe it's main thread on scheduler init, so PageAllocation is not needed.
    pub fn from_existing(stack_ptr: *mut usize, size: usize, stack_addr: *mut usize) -> Self {
        Self {
            stack_pointer: stack_ptr as usize,
            stack_size: size,
            stack_addr: stack_addr as usize,
            abi: ProcessAbi::default(),

            pa: None,
        }
    }

    pub unsafe fn pointer(&self) -> *mut usize {
        self.stack_pointer as *mut usize
    }

    /// Writes one word into a user-space stack page without relying on the
    /// host `usize` width.
    fn write_user_bytes(
        &mut self,
        address_space: &mut AddressSpace<GlobalPagingArchitecture>,
        bytes: &[u8],
    ) {
        debug_assert!(!bytes.is_empty() && bytes.len() <= core::mem::size_of::<usize>());

        let word_size = bytes.len();

        self.stack_pointer -= word_size;

        let page = self.stack_pointer & !(noct_mem::paging::PAGE_SIZE - 1);
        let offset = self.stack_pointer & (noct_mem::paging::PAGE_SIZE - 1);

        debug_assert!(offset + word_size <= noct_mem::paging::PAGE_SIZE);

        address_space.self_map_page_from_virt(page, |data| {
            let raw = data.as_mut_ptr().cast::<u8>();

            unsafe {
                raw.add(offset)
                    .copy_from_nonoverlapping(bytes.as_ptr(), word_size);
            }
        });
    }

    /// Pushes one word of the initial user-space stack payload.
    /// Word size depends on ABI.
    pub unsafe fn push_user_word(
        &mut self,
        address_space: &mut AddressSpace<GlobalPagingArchitecture>,
        value: usize,
    ) {
        let word_size = self.abi.word_size();
        let raw = (value as u64).to_ne_bytes();

        self.write_user_bytes(address_space, &raw[..word_size]);
    }

    /// Pushes one host machine word used by the kernel's initial context and
    /// user-entry trampoline frame.
    pub unsafe fn push_machine_word(
        &mut self,
        address_space: &mut AddressSpace<GlobalPagingArchitecture>,
        value: usize,
    ) {
        let raw = value.to_ne_bytes();

        if self.stack_pointer <= KERNEL_BASE {
            self.write_user_bytes(address_space, &raw);
            return;
        }

        let ptr = unsafe { (self.stack_pointer as *mut u8).sub(WORD_SIZE) };
        unsafe {
            ptr.cast::<usize>().write(value);
        }

        self.stack_pointer = ptr as usize;
    }
}

impl Drop for ThreadStack {
    fn drop(&mut self) {
        if self.stack_addr < KERNEL_BASE {
            // We will free the stack in the sched/mod.rs instead, because we can't reach
            // AddressSpace here.

            return;
            //todo!("It's a user space stack, we need to deallocate it!");
        }

        // Now we creating a stack layout by using `_unchecked` kind of method,
        // because if we created a layout when creating a stack, it will 100% work on this stage too,
        // so we don't have to check.
        unsafe {
            alloc::alloc::dealloc(
                self.stack_addr as *mut u8,
                Layout::from_size_align_unchecked(self.stack_size, STACK_ALIGNMENT),
            )
        };

        qemu_log!("Deallocated!");
    }
}
