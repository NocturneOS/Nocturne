// use crate::paging::PageFlags;
use crate::paging::{Page, PageFlags, PagingHierarchy};
use noct_logger::qemu_log;

pub const PAGE_SIZE: usize = 0x1000;

pub struct X86_64Paging;

pub type GlobalPagingArchitecture = X86_64Paging;

impl PagingHierarchy for X86_64Paging {
    const LEVELS: usize = 4;
    const ENTRIES: usize = 512;
    const RECURSIVE_INDEX: usize = 510;

    fn index_at_level(vaddr: usize, level: usize) -> usize {
        match level {
            // 0 => vaddr >> 39,
            0 => (vaddr >> 39) & 0x1FF,
            1 => (vaddr >> 30) & 0x1FF,
            2 => (vaddr >> 21) & 0x1FF,
            3 => (vaddr >> 12) & 0x1FF,
            _ => unreachable!(),
        }
    }

    // 0x0000_0000_0000_0000 - 0x8000_0000_0000_0000
    fn user_root_entry_count() -> usize {
        256
    }

    fn root() -> &'static [Page] {
        unsafe { core::slice::from_raw_parts(PML4T as *const Page, 512) }
    }
}

/// Canonicalize a 48-bit virtual address by sign-extending bit 47 into the upper bits,
/// as required by x86_64 canonical addressing rules.
const fn canonicalize_vaddr_48(addr: usize) -> usize {
    ((addr << 16) as isize >> 16) as usize
}

const fn vaddr2indices(addr: usize) -> (usize, usize, usize, usize) {
    let addr = canonicalize_vaddr_48(addr);

    let pml4 = (addr >> 39) & 0x1FF;
    let pdpt = (addr >> 30) & 0x1FF;
    let pd = (addr >> 21) & 0x1FF;
    let pt = (addr >> 12) & 0x1FF;

    (pml4, pdpt, pd, pt)
}

// Recursive paging addresses.

const PML4T: usize = 0xFFFF_FF7F_BFDF_E000; // (510, 510, 510, 510)
const PDPT: usize = 0xFFFF_FF7F_BFC0_0000; // (510, 510, 510, 0)
const PDT: usize = 0xFFFF_FF7F_8000_0000; // (510, 510, 0, 0)
const PT: usize = 0xFFFF_FF00_0000_0000; // (510, 0, 0, 0)

#[inline]
pub fn pml4t() -> &'static [usize] {
    unsafe { core::slice::from_raw_parts(PML4T as *const usize, 512) }
}

#[inline]
pub fn pml4t_mut() -> &'static mut [usize] {
    unsafe { core::slice::from_raw_parts_mut(PML4T as *mut usize, 512) }
}

#[inline]
pub fn pdpt(pml4t_idx: usize) -> &'static [usize] {
    unsafe { core::slice::from_raw_parts((PDPT | (pml4t_idx << 12)) as *const usize, 512) }
}

#[inline]
pub fn pdpt_mut(pml4t_idx: usize) -> &'static mut [usize] {
    unsafe { core::slice::from_raw_parts_mut((PDPT | (pml4t_idx << 12)) as *mut usize, 512) }
}

#[inline]
pub fn pd(pml4t_idx: usize, pdpt_idx: usize) -> &'static [usize] {
    unsafe {
        core::slice::from_raw_parts(
            (PDT | (pml4t_idx << 21) | (pdpt_idx << 12)) as *const usize,
            512,
        )
    }
}

#[inline]
pub fn pd_mut(pml4t_idx: usize, pdpt_idx: usize) -> &'static mut [usize] {
    unsafe {
        core::slice::from_raw_parts_mut(
            (PDT | (pml4t_idx << 21) | (pdpt_idx << 12)) as *mut usize,
            512,
        )
    }
}

#[inline]
pub fn pt(pml4t_idx: usize, pdpt_idx: usize, pd_idx: usize) -> &'static [usize] {
    unsafe {
        core::slice::from_raw_parts(
            (PT | (pml4t_idx << 30) | (pdpt_idx << 21) | (pd_idx << 12)) as *const usize,
            512,
        )
    }
}

#[inline]
pub fn pt_mut(pml4t_idx: usize, pdpt_idx: usize, pd_idx: usize) -> &'static mut [usize] {
    unsafe {
        core::slice::from_raw_parts_mut(
            (PT | (pml4t_idx << 30) | (pdpt_idx << 21) | (pd_idx << 12)) as *mut usize,
            512,
        )
    }
}

pub fn map_single_page(physical_address: usize, virtual_address: usize, flags: PageFlags) {
    debug_assert!(
        physical_address % PAGE_SIZE == 0,
        "Physical address not page-aligned"
    );
    debug_assert!(
        virtual_address % PAGE_SIZE == 0,
        "Virtual address not page-aligned"
    );

    let (i_pml4t, i_pdpt, i_pdt, i_pt) = vaddr2indices(virtual_address);
    let v_pdpt = pml4t()[i_pml4t];

    let table_flags = PageFlags::Present | PageFlags::Writeable | (flags & PageFlags::Userspace);

    if v_pdpt == 0 {
        let new_pdpt = noct_physmem_alloc::allocate_one().unwrap();

        pml4t_mut()[i_pml4t] = new_pdpt | table_flags.bits();

        let pdpt_ = pdpt_mut(i_pml4t);
        pdpt_.fill(0);
    }

    let v_pdt = pdpt(i_pml4t)[i_pdpt];

    if v_pdt == 0 {
        let new_pdt = noct_physmem_alloc::allocate_one().unwrap();

        pdpt_mut(i_pml4t)[i_pdpt] = new_pdt | table_flags.bits();

        let pdt_ = pd_mut(i_pml4t, i_pdpt);
        pdt_.fill(0);
    }

    let v_pd = pd(i_pml4t, i_pdpt)[i_pdt];

    if v_pd == 0 {
        let new_pd = noct_physmem_alloc::allocate_one().unwrap();

        pd_mut(i_pml4t, i_pdpt)[i_pdt] = new_pd | table_flags.bits();

        let pt_ = pt_mut(i_pml4t, i_pdpt, i_pdt);
        pt_.fill(0);
    }

    let page_table = pt_mut(i_pml4t, i_pdpt, i_pdt);

    page_table[i_pt] = physical_address | flags.bits() | 1;

    unsafe { x86::tlb::flush(virtual_address) };

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Acquire);
}

pub fn unmap_single_page(virtual_address: usize) {
    let (i_pml4t, i_pdpt, i_pdt, i_pt) = vaddr2indices(virtual_address);
    let v_pdpt = pml4t()[i_pml4t];

    if v_pdpt == 0 {
        return;
    }

    let v_pdt = pdpt(i_pml4t)[i_pdpt];

    if v_pdt == 0 {
        return;
    }

    let v_pd = pd(i_pml4t, i_pdpt)[i_pdt];

    if v_pd == 0 {
        return;
    }

    let page_table = pt_mut(i_pml4t, i_pdpt, i_pdt);

    page_table[i_pt] = 0;

    unsafe { x86::tlb::flush(virtual_address) };

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Acquire);
}

pub fn map_pages(phys_addr: usize, virt_addr: usize, byte_count: usize, flags: PageFlags) {
    let page_size = crate::paging::PAGE_SIZE;
    let pages_count = byte_count.div_ceil(page_size);

    for n in 0..pages_count {
        map_single_page(
            phys_addr + (n * page_size),
            virt_addr + (n * page_size),
            flags,
        );
    }
}

pub fn unmap_pages(virt_addr: usize, byte_count: usize) {
    let page_size = crate::paging::PAGE_SIZE;
    let pages_count = byte_count.div_ceil(page_size);

    for n in 0..pages_count {
        unmap_single_page(virt_addr + (n * page_size));
    }
}

/// Converts virtual address to physical address
/// It doesn't preserve byte offsets from virt_addr, so address is page-size aligned.
pub fn virt2phys(virt_addr: usize) -> Option<usize> {
    let (pml4t_i, pdpt_i, pd_i, pt_i) = vaddr2indices(virt_addr & !0xfff);

    if (pml4t()[pml4t_i] & 1) == 0 {
        return None;
    }

    //

    if (pdpt(pml4t_i)[pdpt_i] & 1) == 0 {
        return None;
    }

    if (pdpt(pml4t_i)[pdpt_i] & (1 << 7)) != 0 {
        let page_base = pdpt(pml4t_i)[pdpt_i] & !0x3fff_ffff;

        return Some(page_base);
    }

    //

    if (pd(pml4t_i, pdpt_i)[pd_i] & 1) == 0 {
        return None;
    }

    if (pd(pml4t_i, pdpt_i)[pd_i] & (1 << 7)) != 0 {
        return Some(pd(pml4t_i, pdpt_i)[pd_i] & !0x1f_ffff);
    }

    //

    if (pt(pml4t_i, pdpt_i, pd_i)[pt_i] & 1) == 0 {
        return None;
    }

    Some(pt(pml4t_i, pdpt_i, pd_i)[pt_i] & !0xfff)
}

/// Converts virtual address to physical address
/// It includes a byte offset from virtual address.
pub fn virt2phys_precise(virt_addr: usize) -> Option<usize> {
    let (pml4t_i, pdpt_i, pd_i, pt_i) = vaddr2indices(virt_addr & !0xfff);

    if (pml4t()[pml4t_i] & 1) == 0 {
        return None;
    }

    //

    if (pdpt(pml4t_i)[pdpt_i] & 1) == 0 {
        return None;
    }

    if (pdpt(pml4t_i)[pdpt_i] & (1 << 7)) != 0 {
        let page_base = pdpt(pml4t_i)[pdpt_i] & !0x3fff_ffff;

        return Some(page_base | (virt_addr & 0x3fff_ffff));
    }

    //

    if (pd(pml4t_i, pdpt_i)[pd_i] & 1) == 0 {
        return None;
    }

    if (pd(pml4t_i, pdpt_i)[pd_i] & (1 << 7)) != 0 {
        let page_base = pd(pml4t_i, pdpt_i)[pd_i] & !0x1f_ffff;

        return Some(page_base | (virt_addr & 0x1f_ffff));
    }

    //

    if (pt(pml4t_i, pdpt_i, pd_i)[pt_i] & 1) == 0 {
        return None;
    }

    Some((pt(pml4t_i, pdpt_i, pd_i)[pt_i] & !0xfff) | (virt_addr & 0xfff))
}

#[inline]
pub fn is_memory_accessible(addr: usize) -> bool {
    virt2phys(addr).is_some()
}

pub fn preinit(available_memory_size: usize) {
    let kernel_start = noct_sysinfo::info().kernel_start;
    let kernel_end = noct_sysinfo::info().kernel_end;
    let kernel_area_end = noct_sysinfo::info().kernel_area_end;

    let kernel_size = kernel_end - kernel_start;
    let complete_kernel_size = kernel_area_end - kernel_start;

    qemu_log!("Kernel: <{:016x} - {:016x}>", kernel_start, kernel_end);
    qemu_log!(
        "Kernel with modules: <{:016x} - {:016x}>",
        kernel_start,
        kernel_area_end
    );
    qemu_log!("Kernel size is: {kernel_size:x}");
    qemu_log!("Complete kernel size is: {complete_kernel_size:x}");

    qemu_log!("Available memory: {:#?}", available_memory_size);
    qemu_log!("Pages: {:?}", available_memory_size / PAGE_SIZE);

    // Divide memory by pages and then by 8 (bits in one byte) - it's the bitmap size.
    let mut phys_bitmap_size = (available_memory_size / PAGE_SIZE) / 8;

    // Align it to usize boundary.
    if !phys_bitmap_size.is_multiple_of(noct_spec::WORD_SIZE) {
        qemu_log!("Aligning it");
        phys_bitmap_size = noct_tools::align_value(phys_bitmap_size, noct_spec::WORD_SIZE);
    }

    noct_sysinfo::info_mut().physical_memory_bitmap_size = Some(phys_bitmap_size);

    qemu_log!("Physical memory bitmap size: {} bytes", phys_bitmap_size);

    // The physical memory bitmap starts at the next page after the kernel area.
    let bitmap_start = kernel_area_end.next_multiple_of(PAGE_SIZE);

    // Combine it together
    let total_needed_size = (bitmap_start - kernel_start) + phys_bitmap_size;

    qemu_log!("Total size: {} bytes", total_needed_size);

    let total_needed_pages = total_needed_size / PAGE_SIZE;

    qemu_log!("Total page count: {}", total_needed_pages);

    let real_kernel_end = kernel_start + total_needed_size;

    qemu_log!(
        "Kernel with modules and bitmap: <{:016x} - {:016x}>",
        kernel_start,
        real_kernel_end
    );

    // The bootstrap page tables only map the first few 2 MiB pages.
    // Extend the mapping so the kernel, boot modules, and the physical
    // memory bitmap are all accessible.
    const EXTENDED_PAGE_SIZE: usize = 0x20_0000;

    let (pml4t_i, pdpt_i, _, _) = vaddr2indices(noct_spec::KERNEL_BASE);
    let pd_table = pd_mut(pml4t_i, pdpt_i);

    for addr in (noct_spec::KERNEL_BASE..real_kernel_end).step_by(EXTENDED_PAGE_SIZE) {
        let idx = GlobalPagingArchitecture::index_at_level(addr, 2);
        let entry = &mut pd_table[idx];

        qemu_log!(
            "Extended page: {:016x} (present: {})",
            addr,
            (*entry & 1) != 0
        );

        // If page is not present, map it.
        if (*entry & 1) == 0 {
            let phys = addr - noct_spec::KERNEL_BASE;

            *entry = Page::new(
                phys,
                PageFlags::Present | PageFlags::Writeable | PageFlags::Extended,
            )
            .raw();

            unsafe { x86::tlb::flush(addr) };
        }
    }

    // We did all checks, let's list the entries.

    for (n, i) in pml4t().iter().enumerate() {
        if *i == 0 || n == 510 {
            continue;
        }

        qemu_log!("PML4T[{n}] = {i:#x}");

        for (n2, i2) in pdpt(n).iter().enumerate() {
            if *i2 == 0 {
                continue;
            }

            qemu_log!("  PDPT[{n2}] = {i2:#x}");

            for (n3, i3) in pd(n, n2).iter().enumerate() {
                if *i3 == 0 {
                    continue;
                }

                qemu_log!("    PD[{n3}] = {i3:#x}");
            }
        }
    }

    qemu_log!("Finished");
}
