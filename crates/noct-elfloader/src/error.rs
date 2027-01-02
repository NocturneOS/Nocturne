use thiserror::Error;

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("system error: {0:?}")]
    System(noct_io::error::Error),
    #[error("invalid ELF type")]
    InvalidELFType,
    #[error("unsupported architecture")]
    UnsupportedArchitecture,
    #[error("ELF parser error: {0:?}")]
    ElfParser(#[from] elf::ParseError),
    #[error("Failed to create a thread")]
    ThreadCreationFail,
    #[error("Failed to initialize a heap")]
    HeapInitializationFail,
}

impl From<noct_io::error::Error> for LoadError {
    fn from(value: noct_io::error::Error) -> Self {
        Self::System(value)
    }
}