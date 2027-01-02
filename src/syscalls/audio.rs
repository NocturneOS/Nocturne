use noct_io::error::{Error, FromPrimitive};
use noct_logger::qemu_log;

use crate::mem::usermem;

pub fn open(id: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    noct_audio::with_device(id, |dev| dev.open()).ok_or(Error::NotFound)?;

    Ok(0)
}

pub fn close(id: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    noct_audio::with_device(id, |dev| dev.close()).ok_or(Error::NotFound)?;

    Ok(0)
}

/// Manages an audio device/card.
/// 
/// * id - A 32-bit word splitted into two 16-bit words.
///        Bits 31..16 represent card ID,
///        Bits 15..0  represent device ID.
///        If id == usize::MAX, the command is interpreted as global (request to the system itself, not card/dev).
/// * command - A usize word representing a command number.
/// * command_data - Data for the command.
///                  Note: The buffer is bidirectional - for some commands it can act as input data, for other as output data buffer.
/// * len - The length of `command_data` buffer.
/// 
/// Returns:
/// - Err(Error::InvalidArgument) - if the command is invalid.
/// - Ok(usize) - Written data byte count. If `len` == 0, a byte count that command WOULD write will be returned.
pub fn manage(
    id: usize,
    command: usize,
    _command_data: usize,
    _len: usize,
    _: usize,
) -> Result<usize, Error> {
    #[derive(FromPrimitive)]
    enum GlobalCommand {
        /// Writes an array of u32 words that represent card ids.
        /// Command Data = output.
        ListCardIds,
    }

    #[derive(FromPrimitive)]
    enum Command {
        /// Gets card info.
        /// Command Data = output:
        /// - u32: name_len
        /// - [u8; name_len]: name
        GetCardInfo,

        /// Writes an array of u32 words that represent device ids for this card.
        /// Command Data = output.
        ListDeviceIdsForCard,

        /// Gets device info.
        /// Command Data = output:
        /// - u8: Channel count (1 for mono, 2 for stereo, ...)
        /// - [u8; channels]: Volume for channel N
        /// - u32: Sample rate (in Hz)
        /// - u16: Name length
        /// - [u8; length]: name
        GetDeviceInfo,
    }

    // That command is for the audio system itself, not for specific device.
    let is_global = command == usize::MAX;
    
    if is_global {
        // Process global commands...
        let command = GlobalCommand::from_usize(command).ok_or(Error::InvalidArgument)?;

        return Err(Error::Unimplemented);
    }

    let command = Command::from_usize(command).ok_or(Error::InvalidArgument)?;

    // let _dev = noct_audio::with_device(id, |dev| {
    //     todo!()
    // }).ok_or(Error::NotFound)?;

    // todo!()

    Err(Error::Unimplemented)
}

pub fn read(_id: usize, _: usize, _: usize, _: usize, _: usize) -> Result<usize, Error> {
    // let _dev = noct_audio::with_device(id, |dev| {
    //     todo!()
    // }).ok_or(Error::NotFound)?;

    Err(Error::Unimplemented)
}

pub fn write(id: usize, data_ptr: usize, len: usize, _: usize, _: usize) -> Result<usize, Error> {
    qemu_log!("Data PTR: {data_ptr:08x?}; LEN: {len:?}");

    let data_ptr = usermem::verify_ptr_range::<u8>(data_ptr, len).ok_or(Error::MemoryError)?;
    let data = unsafe { core::slice::from_raw_parts(data_ptr, len) };

    noct_audio::with_device(id, move |dev| {
        dev.write(data);
    }).ok_or(Error::NotFound)?;

    Ok(len)
}
