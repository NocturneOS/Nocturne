//! Information obtained from an attached drive.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub sector_count: u64,
    pub is_atapi: bool,
}

impl DeviceInfo {
    pub const fn block_size(&self) -> usize {
        if self.is_atapi { 2048 } else { 512 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaStatus {
    Offline,
    Loading,
    Online,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AtapiCapacity {
    pub sector_count: u32,
    pub block_size: u32,
}
