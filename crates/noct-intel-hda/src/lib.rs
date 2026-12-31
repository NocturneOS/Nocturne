#![no_std]

extern crate alloc;

pub mod corb_rirb;
pub mod error;
pub mod regs;
pub mod verb;

use noct_logger::qemu_log;
use noct_mmio::MmioRegion;
use noct_pci::device::PCIDevice;

use crate::{
    corb_rirb::{Corb, Rirb}, error::{Error, HdaResult}, regs::HdaControllerReg,
};

const CLASS: u8 = 4;
const SUBCLASS: u8 = 3;

static HDA_CARD: spin::Once<HdaCard> = spin::Once::new();

pub struct HdaCard {
    device: PCIDevice,

    mmio: MmioRegion,

    // corb: Corb,
    // rirb: Rirb,
    irq: u8,
}

impl HdaCard {
    pub fn probe() -> HdaResult<Self> {
        let dev =
            noct_pci::find_device_by_class_and_subclass(CLASS, SUBCLASS).ok_or(Error::NotFound)?;

        let hda_addr = dev.read_bar(0).ok_or(Error::NotFound)?.address;

        let irq = dev.read32(0x3C) & 0xff;

        dev.enable_bus_mastering();

        qemu_log!("Found HDA: {hda_addr:#x?}; IRQ: {irq:?}");

        let mmio = MmioRegion::map(hda_addr, 0x1000).inspect_err(|e| {
            qemu_log!("HDA probe error: {e:?}");
        })?;

        Self::reset(&mmio);

        qemu_log!("HDA RESET OKAY!");

        let (in_st, out_st) = {
            let data = mmio.read16(HdaControllerReg::GCAP.raw());

            ((data >> 8) & 0b1111, (data >> 12) & 0b1111)
        };

        qemu_log!("Input streams count: {in_st}; Output streams count: {out_st}");

        mmio.write32(0x20, 0);

        // Turn off DMA position transfer
        mmio.write32(HdaControllerReg::DMA_LOW_POSITION_ADDR.raw(), 0);
        mmio.write32(HdaControllerReg::DMA_HIGH_POSITION_ADDR.raw(), 0);

        // Disable synchronization
        mmio.write32(HdaControllerReg::SSYNC.raw(), 0);

        // Stop CORB and RIRB
        mmio.write8(0x4C, 0);
        mmio.write8(0x5C, 0);

        // TODO: Further implementation

        Ok(Self {
            device: dev,
            mmio,
            irq: irq as u8,
        })
    }

    fn reset(mmio: &MmioRegion) {
        mmio.write32(0x08, mmio.read32(0x08) & !1);

        while (mmio.read32(0x08) & 1) != 0 {
            core::hint::spin_loop();
        }

        mmio.write32(0x08, mmio.read32(0x08) | 1);

        while (mmio.read32(0x08) & 1) == 0 {
            core::hint::spin_loop();
        }
    }
}

pub fn init() -> Result<(), Error> {
    let card = HdaCard::probe()?;

    HDA_CARD.call_once(|| card);

    Ok(())
}
