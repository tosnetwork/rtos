// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! TL frames read as the reference parser reads them, for the query ports
//! that answer a malformed frame with the reference parser's own message.
//! A read past the end fails at the position the successful reads reached,
//! and the first failure is the one reported.

pub(crate) const BOOL_TRUE: u32 = 0x9972_75b5;
pub(crate) const BOOL_FALSE: u32 = 0xbc79_9737;

/// A field as the reference parser reads it.
pub(crate) enum Field {
    Int,
    /// A natural number (`#`) that no later field depends on.
    Nat,
    /// The natural number (`#`) the later conditional fields test.
    Mode,
    Long,
    Int256,
    Bytes,
    Bool,
    /// A bare object: its fields in order, without a constructor.
    Bare(&'static [Field]),
    /// Fields present only when the mode has one of these bits.
    If(u32, &'static [Field]),
    /// A boxed type with one constructor.
    Exact(u32, &'static [Field]),
    /// A boxed type with several constructors.
    OneOf(&'static [(u32, &'static [Field])]),
    /// A bare vector of bare elements.
    Vector(&'static [Field]),
}

use Field::*;

pub(crate) struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    mode: u32,
    error: Option<(String, usize)>,
}

impl<'a> Parser<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, mode: 0, error: None }
    }

    pub(crate) fn fail(&mut self, message: &str) {
        if self.error.is_none() {
            self.error = Some((message.to_string(), self.pos));
        }
    }

    /// The bytes not read yet.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Takes `len` bytes, or fails as the reference length check fails.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.error.is_some() {
            return None;
        }
        match self.pos.checked_add(len).filter(|end| *end <= self.data.len()) {
            Some(end) => {
                let bytes = self.data.get(self.pos..end)?;
                self.pos = end;
                Some(bytes)
            }
            None => {
                self.fail("Not enough data to read");
                None
            }
        }
    }

    pub(crate) fn int(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// A string: the reference parser reads the length word, then the
    /// rest rounded as it rounds it.
    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let start = self.pos;
        let head = self.take(4)?;
        let (len, begin, aligned) = match head.first().copied()? {
            len @ 0..=253 => {
                let len = usize::from(len);
                (len, start.checked_add(1)?, (len >> 2) << 2)
            }
            254 => {
                let len = usize::from(*head.get(1)?)
                    | usize::from(*head.get(2)?) << 8
                    | usize::from(*head.get(3)?) << 16;
                (len, start.checked_add(4)?, len.checked_add(3)? >> 2 << 2)
            }
            _ => {
                let more = self.take(4)?;
                let mut len: u64 = 0;
                for (shift, byte) in head.iter().skip(1).chain(more.iter()).enumerate() {
                    len |= u64::from(*byte) << (8 * shift);
                }
                let Some(len) = usize::try_from(len).ok().filter(|len| *len <= usize::MAX - 3)
                else {
                    self.fail("Too big string found");
                    return None;
                };
                (len, start.checked_add(8)?, len.checked_add(3)? >> 2 << 2)
            }
        };
        self.take(aligned)?;
        self.data.get(begin..begin.checked_add(len)?)
    }

    pub(crate) fn fields(&mut self, fields: &[Field]) {
        for field in fields {
            if self.error.is_some() {
                return;
            }
            self.field(field);
        }
    }

    fn nat(&mut self) -> Option<u32> {
        let value = self.int()?;
        if i32::from_le_bytes(value.to_le_bytes()) < 0 {
            self.fail("Variable of type # can't be negative");
            return None;
        }
        Some(value)
    }

    fn field(&mut self, field: &Field) {
        match field {
            Int => {
                self.int();
            }
            Nat => {
                self.nat();
            }
            Mode => {
                if let Some(mode) = self.nat() {
                    self.mode = mode;
                }
            }
            Long => {
                self.take(8);
            }
            Int256 => {
                self.take(32);
            }
            Bytes => {
                self.bytes();
            }
            Bool => {
                if let Some(value) = self.int() {
                    if value != BOOL_TRUE && value != BOOL_FALSE {
                        self.fail("Bool expected");
                    }
                }
            }
            Bare(fields) => self.fields(fields),
            If(bits, fields) => {
                if self.mode & bits != 0 {
                    self.fields(fields);
                }
            }
            Exact(id, fields) => {
                if let Some(value) = self.int() {
                    if value != *id {
                        self.fail("Wrong constructor found");
                        return;
                    }
                    self.fields(fields);
                }
            }
            OneOf(constructors) => {
                if let Some(value) = self.int() {
                    match constructors.iter().find(|(id, _)| *id == value) {
                        Some((_, fields)) => self.fields(fields),
                        None => self.fail(&format!("Unknown constructor found 0x{value:08x}")),
                    }
                }
            }
            Vector(element) => {
                if let Some(count) = self.int() {
                    let left = self.data.len().saturating_sub(self.pos);
                    if usize::try_from(count).map_or(true, |count| left < count) {
                        self.fail("Wrong vector length");
                        return;
                    }
                    for _ in 0..count {
                        self.fields(element);
                        if self.error.is_some() {
                            return;
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn end(&mut self) {
        if self.error.is_none() && self.pos != self.data.len() {
            self.fail("Too much data to fetch");
        }
    }

    pub(crate) fn result(&self) -> Result<(), String> {
        match &self.error {
            Some((message, pos)) => Err(format!("{message} at {pos}")),
            None => Ok(()),
        }
    }
}
