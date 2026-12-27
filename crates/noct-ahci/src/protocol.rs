// NOTE: Ported from the old kernel `NocturneOS-old`

pub const SIGNATURE_SATA: u32 = 0x0000_0101;
pub const SIGNATURE_SATAPI: u32 = 0xEB14_0101;

// TODO: Share commands and other definitions with `noct-ata` crate?

// ATA status register bits.
pub const ATA_SR_BSY: u8 = 0x80;
pub const ATA_SR_DRDY: u8 = 0x40;
pub const ATA_SR_DF: u8 = 0x20;
pub const ATA_SR_DSC: u8 = 0x10;
pub const ATA_SR_DRQ: u8 = 0x08;
pub const ATA_SR_CORR: u8 = 0x04;
pub const ATA_SR_IDX: u8 = 0x02;
pub const ATA_SR_ERR: u8 = 0x01;

// ATA commands used by the driver.
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_PACKET: u8 = 0xA0;
pub const ATA_CMD_IDENTIFY_PACKET: u8 = 0xA1;
pub const ATA_CMD_IDENTIFY: u8 = 0xEC;

// ATA IDENTIFY DEVICE word offsets.
pub const ATA_IDENT_MODEL: usize = 27;
pub const ATA_IDENT_MODEL_WORDS: usize = 20;
pub const ATA_IDENT_MAX_LBA_EXT_LOW: usize = 100;
pub const ATA_IDENT_MAX_LBA_EXT_HIGH: usize = 101;

// ATAPI packet commands.
pub const ATAPI_CMD_READY: u8 = 0x00;
pub const ATAPI_CMD_REQUEST_SENSE: u8 = 0x03;
pub const ATAPI_CMD_START_STOP: u8 = 0x1B;
pub const ATAPI_CMD_READ_CAPACITY: u8 = 0x25;
pub const ATAPI_CMD_READ: u8 = 0xA8;
pub const ATAPI_CMD_READ_16: u8 = 0x88;

// TODO: Since ATA(PI) and AHCI share SCSI defs, maybe it's better to be a separate crate (`noct-scsi`)?

// SCSI sense keys.
pub const SCSI_SENSEKEY_NO_SENSE: u8 = 0x00;
pub const SCSI_SENSEKEY_RECOVERED_ERROR: u8 = 0x01;
pub const SCSI_SENSEKEY_NOT_READY: u8 = 0x02;
pub const SCSI_SENSEKEY_MEDIUM_ERROR: u8 = 0x03;
pub const SCSI_SENSEKEY_HW_ERROR: u8 = 0x04;
pub const SCSI_SENSEKEY_UNIT_ATTENTION: u8 = 0x06;

// SCSI additional sense codes.
pub const SCSI_ASC_NO_INFO: u8 = 0x00;
pub const SCSI_ASC_NO_INDEX: u8 = 0x01;
pub const SCSI_ASC_NO_SEEK_COMPLETE: u8 = 0x02;
pub const SCSI_ASC_FAULT: u8 = 0x03;
pub const SCSI_ASC_NOT_READY: u8 = 0x04;
pub const SCSI_ASC_UNIT_ATTENTION: u8 = 0x06;

// SCSI additional sense code qualifiers for "not ready".
pub const SCSI_ASCQ_NR_NOT_REPORTABLE: u8 = 0x00;
pub const SCSI_ASCQ_NR_BECOMING_READY: u8 = 0x01;
pub const SCSI_ASCQ_NR_SMART_UNIT_REQUIRED: u8 = 0x02;
pub const SCSI_ASCQ_NR_MANUAL_INTERVENTION_REQUIRED: u8 = 0x03;
pub const SCSI_ASCQ_NR_FORMAT_IN_PROGRESS: u8 = 0x04;
pub const SCSI_ASCQ_SELF_TEST_IN_PROGRESS: u8 = 0x09;

/// Decoded REQUEST SENSE response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AtapiErrorCode {
    pub valid: bool,
    pub sense_key: u8,
    pub sense_code: u8,
    pub sense_code_qualifier: u8,
}
