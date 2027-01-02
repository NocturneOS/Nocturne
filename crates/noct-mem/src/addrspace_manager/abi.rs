/// Used to determine where we load binary as-is or using x86 backward compatibility.
#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessAbi {
    #[default]
    Native,
    Compat32,
}

impl ProcessAbi {
    pub const fn word_size(self) -> usize {
        match self {
            Self::Native => core::mem::size_of::<usize>(),
            Self::Compat32 => 4,
        }
    }
}