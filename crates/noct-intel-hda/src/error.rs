pub type HdaResult<T> = Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    NotFound,
    MmioError(noct_mmio::MmioError)
}

impl From<noct_mmio::MmioError> for Error {
    fn from(value: noct_mmio::MmioError) -> Self {
        Self::MmioError(value)
    }
}