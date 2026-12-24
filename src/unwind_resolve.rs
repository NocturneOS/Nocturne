use multiboot2::{BootInformation, BootInformationHeader, ModuleTag};

use crate::BOOT_INFO_ADDR;

fn find_symtab() -> Option<&'static str> {
    let boot_info_addr = *BOOT_INFO_ADDR.get()?;

    let boot_info =
        unsafe { BootInformation::load(boot_info_addr as *const BootInformationHeader) }.ok()?;

    let mo = boot_info.get_tags::<ModuleTag>().find(|x| x.cmdline().ok() == Some("ksyms"))?;

    let kbase = noct_spec::KERNEL_BASE;

    let start = mo.start_address() as usize + kbase;
    let end = mo.end_address() as usize + kbase;

    let slice = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) };

    Some(unsafe { str::from_utf8_unchecked(slice) })
}

fn parse_nm_line(line: &str) -> Option<(usize, &str)> {
    let line = line.trim_end_matches('\r').trim_start();
    if line.is_empty() {
        return None;
    }

    let addr_end = line.find(char::is_whitespace)?;
    let addr = usize::from_str_radix(&line[..addr_end], 16).ok()?;

    let rest = line[addr_end..].trim_start();
    let type_end = rest.find(char::is_whitespace)?;
    let rest = rest[type_end..].trim_start();

    if rest.is_empty() {
        return None;
    }

    Some((addr, rest))
}

/// Returns function name / signature.
pub fn resolve_symbol(addr: usize) -> Option<&'static str> {
    let st = find_symtab()?;

    let mut found = None;

    for line in st.lines() {
        let Some((sym_addr, name)) = parse_nm_line(line) else {
            continue;
        };

        if sym_addr > addr {
            break;
        }

        found = Some(name);
    }

    found
}