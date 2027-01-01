pub type HdaResult<T> = Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    NotFound,
    Timeout,
    InvalidRingSize,
    StreamError(u8),
    UnsupportedRate,
    MmioError(noct_mmio::MmioError),
    DmaError(noct_dma::DmaError),
}

impl From<noct_mmio::MmioError> for Error {
    fn from(value: noct_mmio::MmioError) -> Self {
        Self::MmioError(value)
    }
}

impl From<noct_dma::DmaError> for Error {
    fn from(value: noct_dma::DmaError) -> Self {
        Self::DmaError(value)
    }
}