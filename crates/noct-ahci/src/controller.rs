use noct_cpu::CPURegisters;
use noct_interrupts::handler::register_interrupt_handler;
use noct_logger::qemu_log;
use noct_mmio::MmioRegion;
use noct_pci::bar::BARType;
use spin::Once;

use crate::{
    command,
    error::AhciError,
    port::{Port, PortDeviceKind, read_register, write_register},
    regs::{
        GlobalHostControl, HbaCapabilities, PORT_COUNT, hba as hba_registers,
        port as port_registers,
    },
};

const AHCI_CLASS: u8 = 0x01;
const AHCI_SUBCLASS: u8 = 0x06;
const AHCI_BAR: u8 = 5;

static CONTROLLER: Once<Controller> = Once::new();

/// Returns the initialized AHCI controller, if any.
pub fn controller() -> Option<&'static Controller> {
    CONTROLLER.get()
}

pub fn is_initialized() -> bool {
    CONTROLLER.get().is_some()
}

/// Discovers and initializes the AHCI controller.
pub fn init() -> Result<(), AhciError> {
    if CONTROLLER.get().is_some() {
        return Ok(());
    }

    let controller = Controller::probe()?;
    let controller = CONTROLLER.call_once(|| controller);

    register_interrupt_handler(0x20u8.wrapping_add(controller.irq), irq_handler);

    crate::diskman::register_drives(controller);

    qemu_log!("AHCI initialized");

    Ok(())
}

pub struct Controller {
    mmio: MmioRegion,
    ports: [Option<Port>; PORT_COUNT],
    port_count: u8,
    command_slots: u8,
    irq: u8,
}

impl Controller {
    fn probe() -> Result<Self, AhciError> {
        let device = noct_pci::find_device_by_class_and_subclass(AHCI_CLASS, AHCI_SUBCLASS)
            .ok_or(AhciError::ControllerNotFound)?;

        qemu_log!(
            "Found AHCI controller: {:04x}:{:04x} ({}:{}.{})",
            device.vendor,
            device.device,
            device.bus,
            device.slot,
            device.function
        );

        device.enable_bus_mastering();

        let bar = device
            .read_bar(AHCI_BAR)
            .ok_or(AhciError::MissingBar(AHCI_BAR))?;

        if bar.bar_type != BARType::Memory {
            return Err(AhciError::BarIsNotMemory(AHCI_BAR));
        }

        let mmio = MmioRegion::map(bar.address, bar.length)?;

        let version = mmio.read32(hba_registers::REG_VERSION);
        qemu_log!("AHCI version: {:08x}", version);

        // Checking for BIOS handoff
        if version >= 0x0001_0200
            && (mmio.read32(hba_registers::REG_HOST_CAPABILITIES_EXTENDED)
                & hba_registers::FLAG_CAP2_BOH_SUPPORTED)
                != 0
        {
            let bohc = mmio.read32(hba_registers::REG_BIOS_OS_HANDOFF_CONTROL);
            mmio.write32(
                hba_registers::REG_BIOS_OS_HANDOFF_CONTROL,
                bohc | hba_registers::FLAG_BOHC_OS_OWNED,
            );

            while (mmio.read32(hba_registers::REG_BIOS_OS_HANDOFF_CONTROL)
                & (hba_registers::FLAG_BOHC_BIOS_OWNED | hba_registers::FLAG_BOHC_OS_OWNED))
                == hba_registers::FLAG_BOHC_OS_OWNED
            {
                core::hint::spin_loop();
            }
        } else {
            qemu_log!("AHCI: No BIOS handoff");
        }

        let mut ghc =
            GlobalHostControl::from_raw(mmio.read32(hba_registers::REG_GLOBAL_HOST_CONTROL));
        ghc.set_hba_reset(true);
        ghc.set_ahci_enabled(true);
        mmio.write32(hba_registers::REG_GLOBAL_HOST_CONTROL, ghc.raw());

        while GlobalHostControl::from_raw(mmio.read32(hba_registers::REG_GLOBAL_HOST_CONTROL))
            .hba_reset()
        {
            core::hint::spin_loop();
        }

        let mut ghc =
            GlobalHostControl::from_raw(mmio.read32(hba_registers::REG_GLOBAL_HOST_CONTROL));
        ghc.set_ahci_enabled(true);
        mmio.write32(hba_registers::REG_GLOBAL_HOST_CONTROL, ghc.raw());

        let irq = (device.read32(0x3C) & 0xFF) as u8;
        qemu_log!("AHCI IRQ: {} ({})", irq, irq);

        let capabilities = HbaCapabilities::from_raw(mmio.read32(hba_registers::REG_CAPABILITY));
        let command_slots = capabilities.number_of_command_slots();
        let port_count = capabilities.number_of_ports();

        qemu_log!("AHCI slot count: {}", command_slots);
        qemu_log!("AHCI max port count: {}", port_count);

        let mut implemented_ports = mmio.read32(hba_registers::REG_PORTS_IMPLEMENTED)
            & hba_registers::MASK_PORTS_IMPLEMENTED;

        qemu_log!("AHCI implemented ports: {:08x}", implemented_ports);

        if implemented_ports == 0 {
            implemented_ports = if port_count >= PORT_COUNT as u8 {
                u32::MAX
            } else {
                (1u32 << port_count) - 1
            };

            qemu_log!("AHCI updated implemented ports: {:08x}", implemented_ports);
        }

        let mut ports: [Option<Port>; PORT_COUNT] = [const { None }; PORT_COUNT];

        for (index, port_slot) in ports.iter_mut().enumerate() {
            if implemented_ports & (1u32 << index) == 0 {
                continue;
            }

            qemu_log!("AHCI port {}:", index);

            match Port::bring_up(&mmio, index)? {
                Some(port) => {
                    qemu_log!(
                        "\tDevice attached: signature={:08x}, kind={:?}",
                        port.signature(),
                        port.kind()
                    );

                    if matches!(port.kind(), PortDeviceKind::Sata | PortDeviceKind::Satapi) {
                        match command::identify(&mmio, &port, command_slots, port.is_atapi()) {
                            Ok(info) => {
                                qemu_log!(
                                    "\tIdentified drive: {} sectors, block size {} bytes",
                                    info.sector_count,
                                    info.block_size()
                                );
                                port.set_info(info);
                            }
                            Err(error) => {
                                qemu_log!("\tDrive identification failed: {error:?}");
                            }
                        }
                    }

                    *port_slot = Some(port);
                }
                None => {
                    qemu_log!("\tNo drive attached to port");
                }
            }
        }

        Ok(Self {
            mmio,
            ports,
            port_count,
            command_slots,
            irq,
        })
    }

    pub const fn port_count(&self) -> u8 {
        self.port_count
    }

    pub const fn command_slots(&self) -> u8 {
        self.command_slots
    }

    pub const fn irq(&self) -> u8 {
        self.irq
    }

    pub fn port(&self, index: usize) -> Option<&Port> {
        self.ports.get(index).and_then(Option::as_ref)
    }

    pub fn ports(&self) -> impl Iterator<Item = &Port> {
        self.ports.iter().filter_map(Option::as_ref)
    }

    pub(crate) fn mmio(&self) -> &MmioRegion {
        &self.mmio
    }

    fn handle_interrupt(&self) {
        // ACK the HBA.
        let status = self.mmio.read32(hba_registers::REG_INTERRUPT_STATUS);
        self.mmio
            .write32(hba_registers::REG_INTERRUPT_STATUS, status);

        // And ACK every available (for transfer) port
        for index in 0..PORT_COUNT {
            if status & (1u32 << index) == 0 {
                continue;
            }

            let port_status =
                read_register(&self.mmio, index, port_registers::REG_INTERRUPT_STATUS);
            write_register(
                &self.mmio,
                index,
                port_registers::REG_INTERRUPT_STATUS,
                port_status,
            );
        }
    }
}

extern "C" fn irq_handler(_regs: &mut CPURegisters) {
    if let Some(controller) = controller() {
        controller.handle_interrupt();
    }
}
