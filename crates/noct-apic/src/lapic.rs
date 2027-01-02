use noct_mem::paging::PageFlags;

// This address is chosen so when the page root will be cloned, this entry will be cloned too.
// This address seems to be temporary, because:
// - x64 kernel starts with 0xFFFF_FFFF_8000_0000, so if its end reaches 0xFFFF_FFFF_9000_0000 it will be bad.
#[cfg(target_arch = "x86_64")]
const LAPIC_VIRTUAL_BASE: usize = 0xFFFF_FFFF_9000_0000;

pub struct Lapic {
    base: usize,

    _mem_handle: noct_mem::paging::MappingContext,
}

impl Lapic {
    pub fn init() -> Self {
        let apic_base_msr = unsafe { x86::msr::rdmsr(x86::msr::APIC_BASE) };
        let lapic_base = (apic_base_msr & 0xffff_f000) as usize;

        // Disable x2APIC mode (bit 10) so the LAPIC is accessed through MMIO,
        // and enable the local APIC (bit 11).
        let new_apic_base = (apic_base_msr & !(1 << 10)) | (1 << 11);
        unsafe { x86::msr::wrmsr(x86::msr::APIC_BASE, new_apic_base) };

        #[cfg(target_arch = "x86_64")]
        let lapic_virtual = LAPIC_VIRTUAL_BASE;
        #[cfg(target_arch = "x86")]
        let lapic_virtual = lapic_base;

        let hdl = noct_mem::paging::MappingContext::map(
            lapic_base,
            lapic_virtual,
            4096,
            PageFlags::Writeable | PageFlags::CacheDisable,
        );

        Lapic {
            base: lapic_virtual,
            _mem_handle: hdl,
        }
    }

    #[inline]
    pub fn write(&self, reg: u32, value: u32) {
        unsafe { ((self.base + reg as usize) as *mut u32).write_volatile(value) };
    }

    #[inline]
    pub fn read(&self, reg: u32) -> u32 {
        unsafe { ((self.base + reg as usize) as *mut u32).read_volatile() }
    }
}
