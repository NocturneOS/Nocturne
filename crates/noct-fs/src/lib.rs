#![no_std]

use alloc::vec::Vec;
use noct_fsman::{
    entity::{self, EntityType},
    handles::{
        directory::DirectoryHandle,
        file::{FileHandle, FileOpenMode},
    },
};
use noct_io::{Read, error::Error};

use crate::parser::{PathParser, PathParserBuilder};

extern crate alloc;

pub mod parser;

// Important note: Only absolute paths supported when developing kernel.
// When interacting with user programs via syscalls like `open`, relative paths are supported.

pub fn open_file(path: &str, mode: FileOpenMode) -> noct_io::Result<FileHandle> {
    let realpath = if PathParser::is_absolute(path) {
        path
    } else {
        &PathParser::resolve(path, &noct_sched::this_process().cwd()).ok_or(Error::InvalidPath)?
    };

    let info = parser::PathParserBuilder::new()
        .build()
        .parse(realpath)
        .ok_or(Error::InvalidPath)?;

    let handle = noct_fsman::mount::get_handle(info.disk_id()).ok_or(Error::NoDrive)?;

    handle.open(info.path(), mode)
}

pub fn open_directory(path: &str) -> noct_io::Result<DirectoryHandle> {
    let realpath = if PathParser::is_absolute(path) {
        path
    } else {
        &PathParser::resolve(path, &noct_sched::this_process().cwd()).ok_or(Error::InvalidPath)?
    };

    let info = parser::PathParserBuilder::new()
        .build()
        .parse(&realpath)
        .ok_or(Error::InvalidPath)?;

    let handle = noct_fsman::mount::get_handle(info.disk_id()).ok_or(Error::NoDrive)?;

    handle.opendir(info.path())
}

pub fn info(path: &str) -> noct_io::Result<entity::EntityInfo> {
    let realpath = if PathParser::is_absolute(path) {
        path
    } else {
        &PathParser::resolve(path, &noct_sched::this_process().cwd()).ok_or(Error::InvalidPath)?
    };

    let info = parser::PathParserBuilder::new()
        .build()
        .parse(realpath)
        .ok_or(Error::InvalidPath)?;

    let handle = noct_fsman::mount::get_handle(info.disk_id()).ok_or(Error::NoDrive)?;

    handle.info(info.path())
}

pub fn read_file(path: &str) -> noct_io::Result<Vec<u8>> {
    let realpath = if PathParser::is_absolute(path) {
        path
    } else {
        &PathParser::resolve(path, &noct_sched::this_process().cwd()).ok_or(Error::InvalidPath)?
    };

    let info = info(&realpath)?;

    if info.entity_type != EntityType::File {
        return Err(Error::InvalidEntity);
    }

    let mut buffer: Vec<u8> = alloc::vec![0u8; info.size as _];

    let mut handle = open_file(&realpath, FileOpenMode::Read)?;

    handle.read(&mut buffer)?;

    Ok(buffer)
}
