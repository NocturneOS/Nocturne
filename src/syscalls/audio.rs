use noct_io::error::Error;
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

pub fn manage(
    _id: usize,
    _command: usize,
    _command_data: usize,
    _len: usize,
    _: usize,
) -> Result<usize, Error> {
    // let _dev = noct_audio::with_device(id, |dev| {
    //     todo!()
    // }).ok_or(Error::NotFound)?;

    // That command is for the audio system itself, not for specific device.
    // let _is_global = command == usize::MAX;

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
