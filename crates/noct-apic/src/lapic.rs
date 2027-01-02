use noct_mem::paging::PageFlags;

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

        let hdl = noct_mem::paging::MappingContext::map(
            lapic_base,
            lapic_base,
            4096,
            PageFlags::Writeable | PageFlags::CacheDisable,
        );

        Lapic {
            base: lapic_base,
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
