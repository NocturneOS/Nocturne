pub const PORT_COUNT: usize = 32;
pub const COMMAND_SLOT_COUNT: usize = 32;

/// HBA global register offsets and bits.
pub mod hba {
    pub const REG_CAPABILITY: usize = 0x00;
    pub const REG_GLOBAL_HOST_CONTROL: usize = 0x04;
    pub const REG_INTERRUPT_STATUS: usize = 0x08;
    pub const REG_PORTS_IMPLEMENTED: usize = 0x0C;
    pub const REG_VERSION: usize = 0x10;
    pub const REG_COMMAND_COMPLETION_CONTROL: usize = 0x14;
    pub const REG_COMMAND_COMPLETION_PORTS: usize = 0x18;
    pub const REG_ENCLOSURE_MANAGEMENT_LOCATION: usize = 0x1C;
    pub const REG_ENCLOSURE_MANAGEMENT_CONTROL: usize = 0x20;
    pub const REG_HOST_CAPABILITIES_EXTENDED: usize = 0x24;
    pub const REG_BIOS_OS_HANDOFF_CONTROL: usize = 0x28;

    pub const REG_VENDOR_START: usize = 0xA0;
    pub const REG_VENDOR_END: usize = 0x100;

    pub const MASK_PORTS_IMPLEMENTED: u32 = 0xFFFF_FFFF;
    pub const MASK_INTERRUPT_STATUS_ALL: u32 = 0xFFFF_FFFF;

    /// CAP2 bit: BIOS/OS handoff supported.
    pub const FLAG_CAP2_BOH_SUPPORTED: u32 = 1 << 0;

    /// BOHC bit: BIOS owns the semaphore.
    pub const FLAG_BOHC_BIOS_OWNED: u32 = 1 << 0;
    /// BOHC bit: OS owns the semaphore.
    pub const FLAG_BOHC_OS_OWNED: u32 = 1 << 1;
}

pub const PORT_REGISTER_BASE: usize = 0x100;
pub const PORT_REGISTER_STRIDE: usize = 0x80;

/// Port register offsets and bits.
pub mod port {
    pub const REG_COMMAND_LIST_BASE_LOW: usize = 0x00;
    pub const REG_COMMAND_LIST_BASE_HIGH: usize = 0x04;
    pub const REG_FIS_BASE_LOW: usize = 0x08;
    pub const REG_FIS_BASE_HIGH: usize = 0x0C;
    pub const REG_INTERRUPT_STATUS: usize = 0x10;
    pub const REG_INTERRUPT_ENABLE: usize = 0x14;
    pub const REG_COMMAND: usize = 0x18;
    pub const REG_RESERVED: usize = 0x1C;
    pub const REG_TASK_FILE_DATA: usize = 0x20;
    pub const REG_SIGNATURE: usize = 0x24;
    pub const REG_SATA_STATUS: usize = 0x28;
    pub const REG_SATA_CONTROL: usize = 0x2C;
    pub const REG_SATA_ERROR: usize = 0x30;
    pub const REG_SATA_ACTIVE: usize = 0x34;
    pub const REG_COMMAND_ISSUE: usize = 0x38;
    pub const REG_SATA_NOTIFICATION: usize = 0x3C;
    pub const REG_FIS_BASED_SWITCH_CONTROL: usize = 0x40;

    pub const REG_VENDOR_START: usize = 0x70;
    pub const REG_VENDOR_END: usize = 0x80;

    pub const MASK_INTERRUPT_ALL: u32 = 0xFFFF_FFFF;
    /// PxIS bit: task file error status.
    pub const FLAG_INTERRUPT_TASK_FILE_ERROR: u32 = 1 << 30;
}

/// HBA capabilities register (`CAP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct HbaCapabilities(u32);

impl HbaCapabilities {
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Number of ports, in the range 1..=32.
    pub const fn number_of_ports(self) -> u8 {
        ((self.0 & 0x1F) + 1) as u8
    }

    /// Number of command slots, in the range 1..=32.
    pub const fn number_of_command_slots(self) -> u8 {
        (((self.0 >> 8) & 0x1F) + 1) as u8
    }

    pub const fn supports_64bit_addressing(self) -> bool {
        self.0 & (1 << 31) != 0
    }
}

/// HBA global host control register (`GHC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct GlobalHostControl(u32);

impl GlobalHostControl {
    const RESET_BIT: u32 = 1 << 0;
    const INTERRUPT_ENABLE_BIT: u32 = 1 << 1;
    const AHCI_ENABLE_BIT: u32 = 1 << 31;

    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn hba_reset(self) -> bool {
        self.0 & Self::RESET_BIT != 0
    }

    pub fn set_hba_reset(&mut self, reset: bool) {
        set_bit(&mut self.0, 0, reset);
    }

    pub const fn interrupts_enabled(self) -> bool {
        self.0 & Self::INTERRUPT_ENABLE_BIT != 0
    }

    pub fn set_interrupts_enabled(&mut self, enabled: bool) {
        set_bit(&mut self.0, 1, enabled);
    }

    pub const fn ahci_enabled(self) -> bool {
        self.0 & Self::AHCI_ENABLE_BIT != 0
    }

    pub fn set_ahci_enabled(&mut self, enabled: bool) {
        set_bit(&mut self.0, 31, enabled);
    }
}

/// Interface Communication Control field of `PxCMD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InterfaceCommunicationControl {
    NoChange = 0,
    Active = 1,
    Partial = 2,
    Slumber = 3,
    DeviceSleep = 4,
}

/// Port command and status register (`PxCMD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct PortCommand(u32);

impl PortCommand {
    const ICC_SHIFT: u8 = 28;
    const ICC_MASK: u32 = 0x0F << Self::ICC_SHIFT;

    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn started(self) -> bool {
        self.0 & (1 << 0) != 0
    }

    pub fn set_started(&mut self, started: bool) {
        set_bit(&mut self.0, 0, started);
    }

    pub const fn spin_up_device(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    pub fn set_spin_up_device(&mut self, spin_up: bool) {
        set_bit(&mut self.0, 1, spin_up);
    }

    pub const fn power_on_device(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    pub fn set_power_on_device(&mut self, power_on: bool) {
        set_bit(&mut self.0, 2, power_on);
    }

    pub const fn command_list_overrun(self) -> bool {
        self.0 & (1 << 3) != 0
    }

    pub fn set_command_list_overrun(&mut self, overrun: bool) {
        set_bit(&mut self.0, 3, overrun);
    }

    pub const fn fis_receive_enabled(self) -> bool {
        self.0 & (1 << 4) != 0
    }

    pub fn set_fis_receive_enabled(&mut self, enabled: bool) {
        set_bit(&mut self.0, 4, enabled);
    }

    /// Number of command slots with a command issued.
    pub const fn active_command_slots(self) -> u8 {
        ((self.0 >> 8) & 0x1F) as u8
    }

    pub const fn fis_receive_running(self) -> bool {
        self.0 & (1 << 14) != 0
    }

    pub const fn command_list_running(self) -> bool {
        self.0 & (1 << 15) != 0
    }

    pub const fn interface_communication_control(self) -> u8 {
        ((self.0 & Self::ICC_MASK) >> Self::ICC_SHIFT) as u8
    }

    pub fn set_interface_communication_control(&mut self, control: InterfaceCommunicationControl) {
        self.0 = (self.0 & !Self::ICC_MASK) | ((control as u32) << Self::ICC_SHIFT);
    }
}

/// SATA status register (`PxSSTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct SataStatus(u32);

impl SataStatus {
    pub const DET_NO_DEVICE: u8 = 0;
    pub const DET_PRESENT: u8 = 3;
    pub const IPM_NOT_PRESENT: u8 = 0;
    pub const IPM_ACTIVE: u8 = 1;

    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn device_detection(self) -> u8 {
        (self.0 & 0x0F) as u8
    }

    pub const fn interface_power_management(self) -> u8 {
        ((self.0 >> 8) & 0x0F) as u8
    }

    /// Whether a device is present and its interface is active.
    pub const fn is_device_attached(self) -> bool {
        self.device_detection() == Self::DET_PRESENT
            && self.interface_power_management() == Self::IPM_ACTIVE
    }
}

/// Task file data register (`PxTFD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct TaskFileData(u32);

impl TaskFileData {
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn busy(self) -> bool {
        self.0 & (1 << 7) != 0
    }

    pub const fn data_request(self) -> bool {
        self.0 & (1 << 3) != 0
    }

    pub const fn device_fault(self) -> bool {
        self.0 & (1 << 5) != 0
    }

    pub const fn error(self) -> bool {
        self.0 & (1 << 0) != 0
    }

    pub const fn busy_or_data_request(self) -> bool {
        self.busy() || self.data_request()
    }
}

fn set_bit(value: &mut u32, bit: u8, set: bool) {
    let mask = 1 << bit;

    if set {
        *value |= mask;
    } else {
        *value &= !mask;
    }
}

const _: () = {
    assert!(HbaCapabilities::from_raw(0x1F | (0x1F << 8)).number_of_ports() == 32);
    assert!(HbaCapabilities::from_raw(0x1F | (0x1F << 8)).number_of_command_slots() == 32);
    assert!(SataStatus::from_raw(3 | (1 << 8)).is_device_attached());
};
