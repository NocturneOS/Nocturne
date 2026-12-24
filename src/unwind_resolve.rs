use core::ffi::{CStr, c_char};

use multiboot2::{BootInformation, BootInformationHeader, ModuleTag};

use crate::BOOT_INFO_ADDR;

fn find_symtab() -> Option<&'static str> {
    let boot_info_addr = *BOOT_INFO_ADDR.get()?;

    let boot_info =
        unsafe { BootInformation::load(boot_info_addr as *const BootInformationHeader) }.unwrap();

    let mo = boot_info.get_tags::<ModuleTag>().find(|x| x.cmdline().ok() == Some("ksyms"))?;

    let kbase = noct_spec::KERNEL_BASE;

    let start = mo.start_address() as usize + kbase;
    let end = mo.end_address() as usize + kbase;

    let slice = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) };

    Some(unsafe { str::from_utf8_unchecked(slice) })
}