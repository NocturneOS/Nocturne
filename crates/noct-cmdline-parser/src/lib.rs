#![cfg_attr(not(test), no_std)]

use core::{
    str,
    sync::atomic::{AtomicUsize, Ordering},
};

#[cfg(test)]
pub mod tests;

pub type Parameter<'cmd> = (&'cmd str, Option<&'cmd str>);

#[derive(Debug)]
pub enum ParserError {
    UnexpectedEOF,
}

#[derive(Debug, Clone)]
pub struct Cmdline<'cmd> {
    cmdline: &'cmd str,
}

impl<'cmd> Cmdline<'cmd> {
    pub const fn new(cmdline: &'cmd str) -> Self {
        Self { cmdline }
    }

    #[must_use]
    pub fn into_iter(self) -> CmdlineParser<'cmd> {
        CmdlineParser {
            parser: self.clone(),
            position: AtomicUsize::new(0),
        }
    }

    pub fn find(self, key: &str) -> Option<Option<&'cmd str>> {
        self.into_iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }
}

pub struct CmdlineParser<'cmd> {
    parser: Cmdline<'cmd>,

    position: AtomicUsize,
}

impl<'cmd> CmdlineParser<'cmd> {
    fn get_position(&self) -> usize {
        self.position.load(Ordering::Relaxed)
    }

    fn advance_position(&self) -> usize {
        self.position.fetch_add(1, Ordering::Relaxed)
    }

    fn store_position(&self, pos: usize) {
        self.position.store(pos, Ordering::Relaxed)
    }

    /// Parses a name part of the parameter
    ///
    /// `Ok(None)` means EOS.
    fn parse_name(&self) -> Result<Option<&'cmd str>, ParserError> {
        // Skip whitespaces
        let mut iter = self.parser.cmdline.chars().skip(self.get_position());

        loop {
            let ch = iter.next();

            match ch {
                Some(x) if x.is_whitespace() => {
                    self.advance_position();
                    continue;
                }
                Some(_) => break,
                None => return Err(ParserError::UnexpectedEOF),
            };
        }

        drop(iter);

        // Actual parsing

        let mut offset = 0;

        for i in self
            .parser
            .cmdline
            .chars()
            .skip(self.position.load(Ordering::Relaxed))
        {
            // Names can only contain letters, numbers and the underscore.
            if !(i.is_alphanumeric() || i == '_') {
                break;
            }

            offset += i.len_utf8();
        }

        let total_offset = self.get_position() + offset;

        let part = &self.parser.cmdline[self.get_position()..total_offset];

        self.store_position(total_offset);

        Ok(Some(part))
    }

    /// Parses a value part of the parameter
    ///
    /// `Ok(None)` means no value.
    fn parse_value(&self) -> Result<Option<&'cmd str>, ParserError> {
        let mut offset = 0;

        for i in self.parser.cmdline.chars().skip(self.get_position()) {
            if i.is_whitespace() {
                break;
            }

            offset += i.len_utf8();
        }

        let total_offset = self.get_position() + offset;

        let part = &self.parser.cmdline[self.get_position()..total_offset];

        self.store_position(total_offset);

        Ok(Some(part))
    }

    /// Parses name and value.
    fn parse(&mut self) -> Result<Option<Parameter<'cmd>>, ParserError> {
        let name = match self.parse_name()? {
            Some(n) => n,
            None => return Ok(None),
        };

        if self.parser.cmdline.chars().nth(self.get_position()) != Some('=') {
            return Ok(Some((name, None)));
        }

        self.advance_position();

        let value = self.parse_value().unwrap();

        Ok(Some((name, value)))
    }
}

impl<'cmd> Iterator for CmdlineParser<'cmd> {
    type Item = Parameter<'cmd>;

    fn next(&mut self) -> Option<Self::Item> {
        let name = self.parse();

        name.ok().flatten()
    }
}
