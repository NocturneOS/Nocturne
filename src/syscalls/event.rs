use bitflags::bitflags;
use noct_io::error::Error;

bitflags! {
    pub struct OpenEventFlags: u32 {
        const NoBlock = (1 << 0);
    }
}

pub fn open(flags: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    let flags = OpenEventFlags::from_bits_truncate(flags as _);

    Ok(noct_input_dispatcher::register_this(!flags.contains(OpenEventFlags::NoBlock)))
}
