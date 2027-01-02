//! AHCI port lifecycle and per-port state.

use core::{
    mem::{offset_of, size_of},
    sync::atomic::{Ordering, compiler_fence},
};

use noct_mmio::MmioRegion;
use spin::{Mutex, MutexGuard};

use crate::{
    error::AhciError,
    hba::{COMMAND_TABLE_PRDT_ENTRY_COUNT, CommandTable, PortMemory},
    info::DeviceInfo,
    memory::PortDmaMemory,
    protocol::{SIGNATURE_SATA, SIGNATURE_SATAPI},
    regs::{
        InterfaceCommunicationControl, PORT_REGISTER_BASE, PORT_REGISTER_STRIDE, PortCommand,
        SataStatus, port as port_registers,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortDeviceKind {
    Sata,
    Satapi,
    // XXX: There are any other kinds?
    Other(u32),
}

impl PortDeviceKind {
    pub const fn from_signature(signature: u32) -> Self {
        match signature {
            SIGNATURE_SATA => Self::Sata,
            SIGNATURE_SATAPI => Self::Satapi,
            other => Self::Other(other),
        }
    }
}

pub(crate) struct PortState {
    // Hold the memory allocation
    pub(crate) memory: PortDmaMemory,
    pub(crate) info: Option<DeviceInfo>,
}

/// An initialized, attached AHCI port.
pub struct Port {
    index: usize,
    signature: u32,
    kind: PortDeviceKind,

    state: Mutex<PortState>,
}

impl Port {
    pub(crate) fn bring_up(mmio: &MmioRegion, index: usize) -> Result<Option<Self>, AhciError> {
        let mut command =
            PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));

        // If device is not powered on yet, do it.
        if !command.power_on_device() {
            command.set_power_on_device(true);
            write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

            while PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND))
                .power_on_device()
            {
                core::hint::spin_loop();
            }
        }

        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));

        // If device is not spun up yet, do it.
        if !command.spin_up_device() {
            clear_sata_error(mmio, index);

            write_register(mmio, index, port_registers::REG_SATA_CONTROL, 0);

            command =
                PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
            command.set_spin_up_device(true);
            write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

            let _ = wait_until(LINK_TIMEOUT_MS, || {
                SataStatus::from_raw(read_register(mmio, index, port_registers::REG_SATA_STATUS))
                    .is_device_attached()
            });
        }

        clear_sata_error(mmio, index);

        // Enable FIS receiving
        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_fis_receive_enabled(true);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        let _ = wait_until(LINK_TIMEOUT_MS, || {
            PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND))
                .fis_receive_running()
        });

        // Enable link
        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_interface_communication_control(InterfaceCommunicationControl::Active);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        let status =
            SataStatus::from_raw(read_register(mmio, index, port_registers::REG_SATA_STATUS));

        // If not attached, welp...
        if !status.is_device_attached() {
            return Ok(None);
        }

        // Stop device for now, we will rebase the memory, then `Self::rebase_memory` will start it again.
        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_started(false);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        while PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND))
            .command_list_running()
        {
            core::hint::spin_loop();
        }

        let memory = Self::rebase_memory(mmio, index)?;
        let signature = read_register(mmio, index, port_registers::REG_SIGNATURE);

        Ok(Some(Self {
            index,
            signature,
            kind: PortDeviceKind::from_signature(signature),
            state: Mutex::new(PortState { memory, info: None }),
        }))
    }

    fn rebase_memory(mmio: &MmioRegion, index: usize) -> Result<PortDmaMemory, AhciError> {
        Self::stop_command(mmio, index);

        let mut memory = PortDmaMemory::new()?;

        let command_list_phys = memory.command_list_physical();
        let fis_phys = memory.fis_physical();

        write_register(
            mmio,
            index,
            port_registers::REG_COMMAND_LIST_BASE_LOW,
            command_list_phys as u32,
        );
        write_register(
            mmio,
            index,
            port_registers::REG_COMMAND_LIST_BASE_HIGH,
            ((command_list_phys as u64) >> 32) as u32,
        );
        write_register(
            mmio,
            index,
            port_registers::REG_FIS_BASE_LOW,
            fis_phys as u32,
        );
        write_register(
            mmio,
            index,
            port_registers::REG_FIS_BASE_HIGH,
            ((fis_phys as u64) >> 32) as u32,
        );

        let command_table_base =
            memory.memory().physical_address() + offset_of!(PortMemory, command_tables);
        let port_memory = unsafe { &mut *memory.as_mut_ptr() };

        for (table_index, header) in port_memory.command_list.iter_mut().enumerate() {
            let table_phys = command_table_base + table_index * size_of::<CommandTable>();

            header.prdtl = COMMAND_TABLE_PRDT_ENTRY_COUNT as u16;
            header.set_command_table_base(table_phys as u64);
        }

        compiler_fence(Ordering::Release);
        Self::start_command(mmio, index);

        Ok(memory)
    }

    pub(crate) fn stop_command(mmio: &MmioRegion, index: usize) {
        let mut command =
            PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_started(false);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_fis_receive_enabled(false);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        loop {
            let command =
                PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));

            if !command.fis_receive_running() && !command.command_list_running() {
                break;
            }

            core::hint::spin_loop();
        }
    }

    pub(crate) fn start_command(mmio: &MmioRegion, index: usize) {
        while PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND))
            .command_list_running()
        {
            core::hint::spin_loop();
        }

        let mut command =
            PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_fis_receive_enabled(true);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());

        command = PortCommand::from_raw(read_register(mmio, index, port_registers::REG_COMMAND));
        command.set_started(true);
        write_register(mmio, index, port_registers::REG_COMMAND, command.raw());
    }

    pub const fn index(&self) -> usize {
        self.index
    }

    pub const fn signature(&self) -> u32 {
        self.signature
    }

    pub const fn kind(&self) -> PortDeviceKind {
        self.kind
    }

    pub const fn is_atapi(&self) -> bool {
        matches!(self.kind, PortDeviceKind::Satapi)
    }

    pub(crate) fn lock_state(&self) -> MutexGuard<'_, PortState> {
        self.state.lock()
    }

    pub(crate) fn set_info(&self, info: DeviceInfo) {
        self.state.lock().info = Some(info);
    }

    pub fn info(&self) -> Option<DeviceInfo> {
        self.state.lock().info
    }
}

#[inline]
pub(crate) const fn register_offset(index: usize, register: usize) -> usize {
    PORT_REGISTER_BASE + index * PORT_REGISTER_STRIDE + register
}

#[inline]
pub(crate) fn read_register(mmio: &MmioRegion, index: usize, register: usize) -> u32 {
    mmio.read32(register_offset(index, register))
}

#[inline]
pub(crate) fn write_register(mmio: &MmioRegion, index: usize, register: usize, value: u32) {
    mmio.write32(register_offset(index, register), value);
}

const REGISTER_TIMEOUT_MS: u128 = 10;
const LINK_TIMEOUT_MS: u128 = 100;

fn wait_until(timeout_ms: u128, mut condition: impl FnMut() -> bool) -> bool {
    let start = noct_time::systemclock::get_uptime_millis();

    loop {
        if condition() {
            return true;
        }

        if noct_time::systemclock::get_uptime_millis().saturating_sub(start) >= timeout_ms {
            return false;
        }

        core::hint::spin_loop();
    }
}

fn clear_sata_error(mmio: &MmioRegion, index: usize) {
    write_register(mmio, index, port_registers::REG_SATA_ERROR, 0xFFFF_FFFF);

    let _ = wait_until(REGISTER_TIMEOUT_MS, || {
        read_register(mmio, index, port_registers::REG_SATA_ERROR) == 0
    });
}
