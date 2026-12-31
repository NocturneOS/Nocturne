#![no_std]

extern crate alloc;

pub mod ring;
pub mod error;
pub mod regs;
pub mod stream;
pub mod verb;

use noct_cpu::CPURegisters;
use noct_interrupts::handler::register_interrupt_handler;
use noct_logger::qemu_log;
use noct_mmio::MmioRegion;
use noct_pci::device::PCIDevice;

use crate::{
    ring::{Corb, Rirb}, error::{Error, HdaResult}, regs::ControllerReg,
};

const CLASS: u8 = 4;
const SUBCLASS: u8 = 3;

static HDA_CARD: spin::Once<HdaCard> = spin::Once::new();

pub struct HdaCard {
    device: PCIDevice,

    mmio: MmioRegion,

    corb: Corb,
    rirb: Rirb,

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
            let data = mmio.read16(ControllerReg::GCAP.raw());

            ((data >> 8) & 0b1111, (data >> 12) & 0b1111)
        };

        qemu_log!("Input streams count: {in_st}; Output streams count: {out_st}");

        mmio.write32(0x20, 0);

        // Turn off DMA position transfer
        mmio.write32(ControllerReg::DMA_LOW_POSITION_ADDR.raw(), 0);
        mmio.write32(ControllerReg::DMA_HIGH_POSITION_ADDR.raw(), 0);

        // Disable synchronization
        mmio.write32(ControllerReg::SSYNC.raw(), 0);

        // Stop CORB and RIRB
        mmio.write8(0x4C, 0);
        mmio.write8(0x5C, 0);

        // Init CORB and RIRB.

        let corb = ring::Corb::new(&mmio)?;
        let rirb = ring::Rirb::new(&mmio)?;

        mmio.write16(0x5A, mmio.read16(0x5A) | 1);

        mmio.write8(0x4C, 0b11);
        mmio.write8(0x5C, 0b11);

        register_interrupt_handler(0x20u8.wrapping_add(irq as u8), irq_handler);

        mmio.write32(0x20, (1 << 30) | (1 << 31));

        let this = Self {
            device: dev,
            mmio,

            corb,
            rirb,

            irq: irq as u8,
        };

        {
            let codec_bitmap = this.mmio.read16(0x0E);

            for codec_nr in 0..16 {
                if (codec_bitmap & (1 << codec_nr)) == 0 {
                    continue;
                }

                qemu_log!("Codec: {codec_nr} available!");
            }
        }

        Ok(this)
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

    fn send_verb(&self, verb: u32) -> u32 {
        todo!()
    }
}

extern "C" fn irq_handler(regs: &mut CPURegisters) {

}

pub fn init() -> Result<(), Error> {
    let card = HdaCard::probe()?;

    HDA_CARD.call_once(|| card);

    Ok(())
}
