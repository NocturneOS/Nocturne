#![no_std]

extern crate alloc;

use alloc::{boxed::Box, vec};
use noct_cpu::CPURegisters;
use noct_interrupts::handler::register_interrupt_handler;
use noct_logger::qemu_log;
use x86::io::{inb, inw, outb};

use crate::{
    commands::{ATA_CMD_IDENTIFY, ATA_CMD_IDENTIFY_PACKET},
    dma_prdt::Prdt,
    drive::AtaPhysicalDrive,
    error::{ATAResult, AtaError},
    flags::{ATA_SR_BSY, ATA_SR_DF, ATA_SR_DRQ, ATA_SR_ERR},
    regs::{
        ATA_REG_COMMAND, ATA_REG_DATA, ATA_REG_ERROR, ATA_REG_HDDEVSEL, ATA_REG_LBA0, ATA_REG_LBA1,
        ATA_REG_LBA2, ATA_REG_SECCOUNT0, ATA_REG_STATUS,
    },
};

pub mod atapi;
pub mod commands;
pub mod dma;
pub mod dma_prdt;
pub mod drive;
pub mod error;
pub mod flags;
pub mod info;
pub mod io;
pub mod pio;
pub mod regs;

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum ATABus {
    Primary,
    Secondary,
}

impl ATABus {
    pub fn io(&self) -> u16 {
        match self {
            ATABus::Primary => 0x1F0,
            ATABus::Secondary => 0x170,
        }
    }

    pub fn dma_io_offset(&self) -> u16 {
        match self {
            ATABus::Primary => 0,
            ATABus::Secondary => 8,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum ATADrive {
    Master,
    Slave,
}

// Primary 0x1F0–0x1F7   (Command Block)
// Primary 0x3F6         (Control Block)
// Secondary 0x170–0x177 (Command Block)
// Secondary 0x376       (Control Block)
//
// Command block used for commands/data
// Control block used for drive resets / interrupt control
fn control_port(io: u16) -> u16 {
    match io {
        0x1F0 => 0x3F6,
        0x170 => 0x376,
        _ => io + 0x0C,
    }
}

fn soft_reset(io: u16) -> ATAResult<()> {
    let control = control_port(io);

    unsafe { outb(control, 0x04) };

    ide_400ns_delay(io);

    unsafe { outb(control, 0) };

    ide_400ns_delay(io);
    ide_wait_not_busy(io, 65535)
}

#[inline]
fn ide_select_drive(bus: ATABus, drive: ATADrive) {
    let io = bus.io();

    unsafe {
        outb(
            io + ATA_REG_HDDEVSEL,
            0xA0 | (((drive == ATADrive::Slave) as u8) << 4),
        )
    };

    ide_400ns_delay(io);
}

#[inline]
fn ide_400ns_delay(io: u16) {
    // CONTROL + 0 = ALTSTATUS
    let altstatus = control_port(io);

    unsafe {
        inb(altstatus);
        inb(altstatus);
        inb(altstatus);
        inb(altstatus);
    }
}

fn ide_wait_not_busy(io: u16, mut timeout: usize) -> ATAResult<()> {
    loop {
        let status = unsafe { inb(io + ATA_REG_STATUS) };

        if (status & ATA_SR_BSY) == 0 {
            return Ok(());
        }

        if timeout == 0 {
            return Err(AtaError::TimedOut);
        }

        timeout -= 1;

        core::hint::spin_loop();
    }
}

fn ide_poll_drq(io: u16, mut timeout: usize) -> ATAResult<()> {
    loop {
        let status = unsafe { inb(io + ATA_REG_STATUS) };

        if (status & ATA_SR_BSY) != 0 {
            if timeout == 0 {
                return Err(AtaError::TimedOut);
            }

            timeout -= 1;
            core::hint::spin_loop();
            continue;
        }

        if (status & (ATA_SR_ERR | ATA_SR_DF)) != 0 {
            return Err(unsafe { AtaError::ErrorSet(inb(io + ATA_REG_ERROR)) });
        }

        if (status & ATA_SR_DRQ) != 0 {
            return Ok(());
        }

        if timeout == 0 {
            return Err(AtaError::TimedOut);
        }

        timeout -= 1;

        core::hint::spin_loop();
    }
}

fn ide_poll_bsy(io: u16, timeout: usize) -> ATAResult<()> {
    ide_wait_not_busy(io, timeout)?;

    let status = unsafe { inb(io + ATA_REG_STATUS) };

    if (status & (ATA_SR_ERR | ATA_SR_DF)) != 0 {
        return Err(unsafe { AtaError::ErrorSet(inb(io + ATA_REG_ERROR)) });
    }

    Ok(())
}

fn ide_poll(io: u16) -> ATAResult<()> {
    ide_400ns_delay(io);

    ide_poll_bsy(io, 65535)?;
    ide_poll_drq(io, 65535)?;

    Ok(())
}

fn identify(bus: ATABus, drive: ATADrive) -> ATAResult<AtaPhysicalDrive> {
    let io = bus.io();

    qemu_log!("Identifying {bus:?} {drive:?}");

    soft_reset(io)?;
    ide_select_drive(bus, drive);

    unsafe {
        outb(io + ATA_REG_SECCOUNT0, 0);
        outb(io + ATA_REG_LBA0, 0);
        outb(io + ATA_REG_LBA1, 0);
        outb(io + ATA_REG_LBA2, 0);
    }

    unsafe {
        outb(io + ATA_REG_COMMAND, ATA_CMD_IDENTIFY);
    }

    // ATAPI devices abort ATA IDENTIFY and leave the ATAPI signature.
    // So just wait until it's not busy.
    ide_400ns_delay(io);
    ide_wait_not_busy(io, 65535)?;

    let status = unsafe { inb(io + ATA_REG_STATUS) };

    qemu_log!("Status: {}; Err: {}", status, status & ATA_SR_ERR);

    let mut ide_buf = vec![0u8; 512];

    // Check for ATAPI.
    // If error is set and following regs contain 0x01, 0x01, 0x14, 0xEB
    // then the device is a packet device,
    // and `IDENTIFY PACKET DEVICE` (0xA1) should be used.
    if (status & ATA_SR_ERR) != 0 {
        let seccount = unsafe { inb(io + ATA_REG_SECCOUNT0) };
        let lba_l = unsafe { inb(io + ATA_REG_LBA0) };
        let lba_m = unsafe { inb(io + ATA_REG_LBA1) };
        let lba_h = unsafe { inb(io + ATA_REG_LBA2) };

        if seccount == 0x01 && lba_l == 0x01 && lba_m == 0x14 && lba_h == 0xEB {
            qemu_log!("ATAPI!");

            unsafe { outb(io + ATA_REG_COMMAND, ATA_CMD_IDENTIFY_PACKET) };

            ide_poll(io)?;

            for i in (0..512).step_by(2) {
                let word = unsafe { inw(io + ATA_REG_DATA) };

                ide_buf[i] = ((word >> 8) & 0xff) as u8;
                ide_buf[i + 1] = (word & 0xff) as u8;
            }

            let identity: info::ATADriveInfo = ide_buf.try_into().unwrap();

            let mut drive = AtaPhysicalDrive {
                bus,
                drive,
                is_packet: true,
                prdt: if identity.is_dma_supported() {
                    Some(Prdt::new())
                } else {
                    None
                },
                identity,
                block_capacity: None,
                block_size: 2048,
                diskman_id: Some(noct_diskman::generate_new_id("ata")),
            };

            let (capacity, block_size) = match atapi::read_medium_capacity(&drive) {
                Ok((last_lba, block_size)) => (
                    last_lba.saturating_add(1),
                    if block_size == 0 { 2048 } else { block_size },
                ),
                Err(_) => (0, 2048),
            };

            qemu_log!("Capacity: {capacity} blocks of {block_size} bytes");

            drive.block_capacity = Some(capacity);
            drive.block_size = block_size;

            return Ok(drive);
        }

        return Err(unsafe { AtaError::ErrorSet(inb(io + ATA_REG_ERROR)) });
    }

    if status != 0 {
        ide_poll(io)?;

        for i in (0..512).step_by(2) {
            let word = unsafe { inw(io + ATA_REG_DATA) };

            ide_buf[i] = ((word >> 8) & 0xff) as u8;
            ide_buf[i + 1] = (word & 0xff) as u8;
        }

        let identity: info::ATADriveInfo = ide_buf.try_into().unwrap();
        let block_size = identity.sector_size();

        return Ok(AtaPhysicalDrive {
            bus,
            drive,
            is_packet: false,
            prdt: if identity.is_dma_supported() {
                Some(Prdt::new())
            } else {
                None
            },
            identity,
            block_capacity: None,
            block_size,
            diskman_id: Some(noct_diskman::generate_new_id("ata")),
        });
    }

    Err(AtaError::NoDrive)
}

fn check_all() {
    for bus in [ATABus::Primary, ATABus::Secondary] {
        for drive in [ATADrive::Master, ATADrive::Slave] {
            let result = identify(bus, drive);

            match result {
                Ok(drv) => {
                    qemu_log!("{bus:?} {drive:?} => OK!");

                    qemu_log!(
                        "Model: {:?}; FW: {:?}; Serial: {:?}",
                        drv.info().model_name(),
                        drv.info().firmware(),
                        drv.info().serial()
                    );

                    qemu_log!("Sector size: {:?}", drv.block_size);

                    // {
                    //     if drv.info().is_removable_media_device() {
                    //         let mut data = vec![0u8; 2048];

                    //         drv.read(0, &mut data).unwrap();

                    //         qemu_log!("{:x?}", &data[..128]);
                    //     }
                    // }

                    // FIXME: Remove that condition when I make Packet ATA work.
                    noct_diskman::register_drive(Box::new(drv)).ok();
                }
                Err(e) => {
                    qemu_log!("{bus:?} {drive:?} => Err({e:?})!");
                }
            }
        }
    }
}

extern "C" fn primary_bus_irq(_regs: &mut CPURegisters) {
    unsafe { inb(ATABus::Primary.io() + ATA_REG_STATUS) };
}

extern "C" fn secondary_bus_irq(_regs: &mut CPURegisters) {
    unsafe { inb(ATABus::Secondary.io() + ATA_REG_STATUS) };
}

pub fn init() {
    register_interrupt_handler(0x20 + 14, primary_bus_irq);
    register_interrupt_handler(0x20 + 15, secondary_bus_irq);

    dma::init()
        .inspect_err(|_| {
            qemu_log!("ATA DMA initialization failed. Falling back to PIO");
        })
        .ok();

    check_all();
}
