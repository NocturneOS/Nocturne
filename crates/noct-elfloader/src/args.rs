use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use noct_io::error::Error;
use noct_mem::addrspace_manager::AddressSpace;
use noct_mem::addrspace_manager::abi::ProcessAbi;
use noct_mem::paging::GlobalPagingArchitecture;

#[derive(Default)]
pub struct LaunchArgs {
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl LaunchArgs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arg(mut self, arg: String) -> Self {
        self.args.push(arg);

        self
    }

    pub fn args(mut self, args: &[String]) -> Self {
        self.args.extend_from_slice(args);

        self
    }

    pub fn env(mut self, key: String, value: String) -> Self {
        self.env.insert(key, value);

        self
    }

    pub fn envs(mut self, kv: &[(&str, &str)]) -> Self {
        for &(k, v) in kv {
            self.env.insert(k.to_string(), v.to_string());
        }

        self
    }

    // Returns NUL-terminated raw bytes and the start offset of every entry.
    fn assemble_args(&self) -> (Vec<u8>, Vec<usize>) {
        let mut buf = Vec::new();
        let mut offsets = Vec::with_capacity(self.args.len());

        for arg in &self.args {
            offsets.push(buf.len());
            buf.extend_from_slice(arg.as_bytes());
            buf.push(0);
        }

        (buf, offsets)
    }

    // Returns NUL-terminated `KEY=VALUE` raw bytes and the start offset of every entry.
    fn assemble_envs(&self) -> (Vec<u8>, Vec<usize>) {
        let mut buf = Vec::new();
        let mut offsets = Vec::with_capacity(self.env.len());

        for (key, value) in &self.env {
            offsets.push(buf.len());

            let entry = format!("{key}={value}");
            buf.extend_from_slice(entry.as_bytes());
            buf.push(0);
        }

        (buf, offsets)
    }

    /// Builds the initial user stack payload.
    ///
    /// The resulting stack layout at the initial stack
    /// pointer is:
    ///
    /// ```text
    /// [argc] [argv] [envp]
    /// argv[] -> NULL
    /// envp[] -> NULL
    /// "arg0\0" "arg1\0" ... "KEY=VALUE\0" ...
    /// ```
    pub fn finalize(self, abi: ProcessAbi, user_space_top: usize) -> noct_io::Result<Vec<usize>> {
        const STACK_ALIGNMENT: usize = 16;

        let (args_bytes, args_offsets) = self.assemble_args();
        let (env_bytes, env_offsets) = self.assemble_envs();

        // Header (argc, argv, envp) + pointer arrays with their NULL terminators.
        let word_size = abi.word_size();
        let argv_array_offset = 3 * word_size; // Magic number: 3 components - argc, argv, envp
        let argv_array_size = (args_offsets.len() + 1) * word_size;
        let envp_array_offset = argv_array_offset + argv_array_size;
        let envp_array_size = (env_offsets.len() + 1) * word_size;
        let strings_offset = envp_array_offset + envp_array_size;

        let data_size = strings_offset + args_bytes.len() + env_bytes.len();
        let total_size = data_size.next_multiple_of(STACK_ALIGNMENT);

        let stack_pointer = user_space_top
            .checked_sub(total_size)
            .ok_or(Error::MemoryError)?;

        let mut buf = vec![0u8; total_size];

        let write_word = |buf: &mut [u8], offset: usize, value: usize| match abi {
            ProcessAbi::Native => {
                let bytes = value.to_ne_bytes();
                buf[offset..offset + bytes.len()].copy_from_slice(&bytes);
            }
            ProcessAbi::Compat32 => {
                debug_assert!(value <= u32::MAX as usize);
                
                let bytes = (value as u32).to_ne_bytes();
                buf[offset..offset + bytes.len()].copy_from_slice(&bytes);
            }
        };

        // Header.
        write_word(&mut buf, 0, args_offsets.len());
        write_word(&mut buf, word_size, stack_pointer + argv_array_offset);
        write_word(&mut buf, 2 * word_size, stack_pointer + envp_array_offset);

        // argv pointer array + NULL terminator.
        for (i, offset) in args_offsets.iter().enumerate() {
            write_word(
                &mut buf,
                argv_array_offset + i * word_size,
                stack_pointer + strings_offset + *offset,
            );
        }

        // envp pointer array + NULL terminator (already zeroed by vec![]).
        for (i, offset) in env_offsets.iter().enumerate() {
            write_word(
                &mut buf,
                envp_array_offset + i * word_size,
                stack_pointer + strings_offset + args_bytes.len() + *offset,
            );
        }

        // Strings.
        let strings_end = strings_offset + args_bytes.len();
        buf[strings_offset..strings_end].copy_from_slice(&args_bytes);
        buf[strings_end..strings_end + env_bytes.len()].copy_from_slice(&env_bytes);

        // IMPORTANT: `create_thread` pushes the slice in order onto a downward-growing
        // stack, so reverse the words to get the desired ascending layout.
        Ok(buf
            .chunks_exact(word_size)
            .rev()
            .map(|chunk| {
                // let bytes: [u8; size_of::<usize>()] =
                //     chunk.try_into().expect("word-sized chunk");
                match abi {
                    ProcessAbi::Native => {
                        usize::from_ne_bytes(chunk.try_into().expect("word-sized chunk"))
                    }
                    ProcessAbi::Compat32 => {
                        u32::from_ne_bytes(chunk.try_into().expect("word-sized chunk")) as usize
                    }
                }
            })
            .collect())
    }
}
