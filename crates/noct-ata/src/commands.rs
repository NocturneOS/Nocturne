pub const ATA_CMD_READ_PIO: u8 = 0x20;
pub const ATA_CMD_READ_PIO_EXT: u8 = 0x24;
pub const ATA_CMD_READ_DMA: u8 = 0xC8;
pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub const ATA_CMD_WRITE_PIO: u8 = 0x30;
pub const ATA_CMD_WRITE_PIO_EXT: u8 = 0x34;
pub const ATA_CMD_WRITE_DMA: u8 = 0xCA;
pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_CACHE_FLUSH: u8 = 0xE7;
pub const ATA_CMD_CACHE_FLUSH_EXT: u8 = 0xEA;
pub const ATA_CMD_PACKET: u8 = 0xA0;
pub const ATA_CMD_IDENTIFY_PACKET: u8 = 0xA1;
pub const ATA_CMD_IDENTIFY: u8 = 0xEC;

/// Feature bit in the PACKET command that selects DMA for the data phase.
pub const ATAPI_PKT_DMA: u8 = 1 << 0;

pub const ATAPI_CMD_READY: u8 = 0x00;
pub const ATAPI_CMD_RQ_SENSE: u8 = 0x03;
pub const ATAPI_CMD_START_STOP: u8 = 0x1B;
pub const ATAPI_CMD_READ_CAPACITY: u8 = 0x25;
pub const ATAPI_CMD_READ: u8 = 0xA8;
pub const ATAPI_CMD_READ16: u8 = 0x88;
