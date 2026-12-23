// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Message layout selection and the ordered writes following the header.
type Result<T> = std::result::Result<T, ()>;

#[derive(Clone, Copy)]
struct Part {
    id: u8,
    bits: u16,
    refs: u8,
    fails: bool,
    seal_fails: bool,
}
impl Part {
    fn new(id: u8) -> Self {
        let refs = kani::any();
        kani::assume(refs <= 4);
        Self {
            id,
            bits: kani::any::<u16>() & 1023,
            refs,
            fails: kani::any(),
            seal_fails: kani::any(),
        }
    }
    fn write_to_new_cell(&self) -> Result<BuilderData> {
        if self.fails {
            return Err(());
        }
        Ok(BuilderData { part: *self, trace: 0 })
    }
    fn remainig(&self) -> (usize, usize) {
        (self.bits as usize, self.refs as usize)
    }
    fn into_cell(self) -> Result<Self> {
        if self.seal_fails {
            Err(())
        } else {
            Ok(self)
        }
    }
}

struct Message {
    header: Part,
    init: Option<Part>,
    body: Option<Part>,
}
impl Message {
    fn state_init(&self) -> Option<&Part> {
        self.init.as_ref()
    }
}

struct BuilderData {
    part: Part,
    trace: u32,
}
impl BuilderData {
    fn length_in_bits(&self) -> usize {
        self.part.bits as usize
    }
    fn bits_used(&self) -> usize {
        self.length_in_bits()
    }
    fn references_used(&self) -> usize {
        self.part.refs as usize
    }
    fn into_cell(self) -> Result<Part> {
        self.part.into_cell()
    }

    // Nonzero nibbles encode the order of the tag and data writes.
    fn record(&mut self, tag: u8, bits: u16, refs: u8) -> Result<&mut Self> {
        if self.part.bits + bits > 1023 || self.part.refs + refs > 4 {
            return Err(());
        }
        self.part.bits += bits;
        self.part.refs += refs;
        self.trace = self.trace * 16 + u32::from(tag);
        Ok(self)
    }
    fn append_bit_one(&mut self) -> Result<&mut Self> {
        self.record(2, 1, 0)
    }
    fn append_bit_zero(&mut self) -> Result<&mut Self> {
        self.record(1, 1, 0)
    }
    fn append_builder(&mut self, b: &Self) -> Result<&mut Self> {
        self.record(b.part.id, b.part.bits, b.part.refs)
    }
    fn checked_append_references_and_data(&mut self, p: &Part) -> Result<&mut Self> {
        self.record(p.id, p.bits, p.refs)
    }
    fn checked_append_reference(&mut self, p: Part) -> Result<&mut Self> {
        self.record(8 + p.id, 0, 1)
    }
}

include!(concat!(env!("OUT_DIR"), "/layout.rs"));

// A referenced, present field costs a single slot. Absent fields only
// contribute their selector bits, even if the caller passes Some(true).
fn cost(p: Option<Part>, by_ref: bool) -> (u16, u8) {
    match p {
        None => (0, 0),
        Some(_) if by_ref => (0, 1),
        Some(v) => (v.bits, v.refs),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn send_layout() {
    let h = Part::new(3);
    let i = Part::new(4);
    let b = Part::new(5);
    let init = kani::any::<bool>().then_some(i);
    let body = kani::any::<bool>().then_some(b);
    let message = Message { header: h, init, body };
    let pb = kani::any::<Option<bool>>();
    let pi = kani::any::<Option<bool>>();
    let got = message.serialize_with_params(pb, pi);

    let size = |br, ir| {
        let (ib, ic) = cost(init, ir);
        let (bb, bc) = cost(body, br);
        (h.bits + 2 + u16::from(init.is_some()) + ib + bb, h.refs + ic + bc)
    };
    let fits = |(bits, refs): (u16, u8)| bits <= 1023 && refs <= 4;
    // Choose the least number of referenced parts, preferring an
    // inline body on a tie. Only paired overrides force a layout.
    let forced = pb.zip(pi);
    let (br, ir) = forced.unwrap_or_else(|| {
        for pair in [(false, false), (false, true), (true, false)] {
            if fits(size(pair.0, pair.1)) {
                return pair;
            }
        }
        (true, true)
    });
    let (bits, refs) = size(br, ir);
    let convertible = !h.fails
        && !(init.is_some() && (i.fails || (ir && i.seal_fails)))
        && !(body.is_some() && br && b.seal_fails);
    let success = convertible && fits((bits, refs));
    assert!(got.is_ok() == success);
    if let Ok((out, x, y)) = got {
        assert!((x, y) == (br, ir));
        assert!(out.part.bits == bits && out.part.refs == refs);
        let prefix = match (init.is_some(), ir) {
            (false, _) => 0x1,
            (true, false) => 0x214,
            (true, true) => 0x22c,
        };
        let trace = match (body.is_some(), br) {
            (false, _) => prefix * 16 + 1,
            (true, false) => prefix * 256 + 0x15,
            (true, true) => prefix * 256 + 0x2d,
        };
        assert!(out.trace == trace);
    }
    let auto = forced.is_none();
    let both = body.is_some() && init.is_some();
    kani::cover!(auto && both && success && !br && !ir);
    kani::cover!(auto && both && success && !br && ir);
    kani::cover!(auto && both && success && br && !ir);
    kani::cover!(auto && both && success && br && ir);
    kani::cover!(!auto && both && success && !br && !ir);
    kani::cover!(!auto && both && success && !br && ir);
    kani::cover!(!auto && both && success && br && !ir);
    kani::cover!(!auto && both && success && br && ir);
    kani::cover!(success && bits == 1023 && refs == 4);
    kani::cover!(convertible && bits == 1024 && refs == 4);
    kani::cover!(convertible && bits == 1023 && refs == 5);
    kani::cover!(success && !both && body.is_none() && init.is_none() && br && ir);
    kani::cover!(success && pb.is_none() && pi == Some(!ir));
    kani::cover!(success && pi.is_none() && pb == Some(!br));
    kani::cover!(both && !success && h.fails);
    kani::cover!(both && !success && !h.fails && i.fails);
    kani::cover!(
        both && !success
            && !h.fails
            && !i.fails
            && (!ir || !i.seal_fails)
            && br
            && b.seal_fails
            && fits((bits, refs))
    );
    kani::cover!(
        both && !success && !h.fails && !i.fails && ir && i.seal_fails && fits((bits, refs))
    );
    kani::cover!(both && success && !br && !ir && b.seal_fails && i.seal_fails);
}
