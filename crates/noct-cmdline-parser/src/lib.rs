#![no_std]

use core::str;

use alloc::{
    collections::BTreeMap,
    string::String,
    vec::Vec,
};

extern crate alloc;

pub struct CmdlineParser<'cmd> {
    cmdline: &'cmd str,
}

impl<'cmd> CmdlineParser<'cmd> {
    pub const fn new(cmdline: &'cmd str) -> Self {
        Self { cmdline }
    }

    fn parse_name(&self) -> Option<&str> {
        todo!()
    }

    fn parse_value(&self) -> Option<&str> {
        todo!()
    }

    pub fn parse(&self) -> Cmdline {
        todo!()
    }
}

#[derive(Debug)]
pub struct Cmdline {
    stems: BTreeMap<String, Option<String>>,
}

impl Cmdline {
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.stems.get(key)?.as_deref()
    }

    pub fn get_usize(&self, key: &str) -> Option<Result<usize, <usize as str::FromStr>::Err>> {
        self.stems.get(key)?.as_ref().map(|x| x.parse::<usize>())
    }

    pub fn get_isize(&self, key: &str) -> Option<Result<isize, <isize as str::FromStr>::Err>> {
        self.stems.get(key)?.as_ref().map(|x| x.parse::<isize>())
    }

    // TODO: Specify normal E type for Result<T, E>
    pub fn get_array(&self, key: &str) -> Option<Result<Vec<&str>, ()>> {
        self.stems
            .get(key)?
            .as_ref()
            .map(|x| Ok(x.split(',').collect::<Vec<_>>()))
    }
}
