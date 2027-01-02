pub type DiskManResult<T> = core::result::Result<T, DiskManError>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiskManError {
    DiskNotFound,
    NoMedium,
    ReadError,
    WriteError,
    TimedOut,
    ControlError,
    LocationOutOfBounds,
    IOError,
    BufferError,
    UnsupportedOperation,
}
