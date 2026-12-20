//! DHCP decisions shared by the daemon and the standalone Verus check.

#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PENDING: usize = 4096;

// The caller supplies the live owner of the transaction key, if any.
// A retransmission replaces a record even when the table is full.
#[cfg_attr(verus_keep_ghost, verus_spec(allow =>
    ensures
        allow == (owner == Some(lan) || (owner.is_none() && count < MAX_PENDING)),
        allow && owner.is_none() ==> count + 1 <= MAX_PENDING,
        allow && owner.is_some() ==> owner == Some(lan),
))]
pub fn admit_transaction(owner: Option<u32>, lan: u32, count: usize) -> bool {
    match owner {
        Some(index) => index == lan,
        None => count < MAX_PENDING,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

// Addresses are normalized by the packet adapter. Only usable unicast
// requested/assigned addresses are represented as Some.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Message {
    pub kind: Kind,
    pub giaddr: u32,
    pub server: Option<u32>,
    pub address: Option<u32>,
}

#[cfg_attr(verus_keep_ghost, verus_spec(accept =>
    ensures
        accept == (
            !expired
            && ((request.kind == Kind::Discover && reply.kind == Kind::Offer)
                || (request.kind == Kind::Request && (reply.kind == Kind::Ack || reply.kind == Kind::Nak))
                || (request.kind == Kind::Inform && reply.kind == Kind::Ack))
            && (reply.giaddr == 0 || reply.giaddr == request.giaddr)
            && (request.server.is_none() || request.server == reply.server)
            && ((request.kind == Kind::Request && reply.kind == Kind::Ack) ==>
                (reply.address.is_some() && (request.address.is_none() || request.address == reply.address)))
        ),
))]
pub fn matches_reply(request: Message, reply: Message, expired: bool) -> bool {
    if expired
        || !matches!(
            (request.kind, reply.kind),
            (Kind::Discover, Kind::Offer)
                | (Kind::Request, Kind::Ack | Kind::Nak)
                | (Kind::Inform, Kind::Ack)
        )
    {
        return false;
    }
    if reply.giaddr != 0 && reply.giaddr != request.giaddr {
        return false;
    }
    if request.server.is_some() && request.server != reply.server {
        return false;
    }
    if matches!((request.kind, reply.kind), (Kind::Request, Kind::Ack)) {
        return reply.address.is_some()
            && (request.address.is_none() || request.address == reply.address);
    }
    true
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAD: u8 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const END: u8 = 255;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Field {
    pub code: u8,
    pub value: std::ops::Range<usize>,
}

#[cfg(verus_keep_ghost)]
verus! {
    // Reference grammar for one option area. Only a code byte can be PAD
    // or END. A length-delimited value consumes all its bytes, even 0 or 255.
    pub open spec fn area_spec(
        data: &[u8], pos: usize, end: usize, fields: Seq<Field>,
    ) -> Option<(Seq<Field>, usize)>
        decreases end - pos,
    {
        if end > data.len() || pos >= end {
            None
        } else if data[pos as int] == 255 {
            Some((fields, pos))
        } else if data[pos as int] == 0 {
            area_spec(data, (pos + 1) as usize, end, fields)
        } else if pos + 2 > end || pos + 2 + data[pos + 1] as int > end {
            None
        } else {
            let next = (pos + 2 + data[pos + 1] as int) as usize;
            let field = Field {
                code: data[pos as int],
                value: (pos + 2) as usize..next,
            };
            area_spec(data, next, end, fields.push(field))
        }
    }

    pub open spec fn fields_in_area(data: &[u8], fields: Seq<Field>, start: usize, end: usize) -> bool {
        forall|i: int| 0 <= i < fields.len() ==> {
            let field = #[trigger] fields[i];
            &&& start + 2 <= field.value.start <= field.value.end <= end
            &&& field.code != PAD && field.code != END
            &&& data[field.value.start - 2] == field.code
            &&& data[field.value.start - 1] == field.value.end - field.value.start
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        area_spec(data, area.start, area.end, Seq::empty()) == match result {
            Some((fields, stop)) => Some((fields@, stop)),
            None => None,
        },
        result.is_some() ==> {
            let (fields, stop) = result.unwrap();
            &&& area.start <= stop < area.end <= data.len()
            &&& data[stop as int] == END
            &&& fields_in_area(data, fields@, area.start, stop)
        },
))]
pub fn parse_area(data: &[u8], area: std::ops::Range<usize>) -> Option<(Vec<Field>, usize)> {
    let mut offset = area.start;
    let end = area.end;
    if end > data.len() {
        return None;
    }
    let mut fields: Vec<Field> = Vec::new();
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            area.start <= offset,
            end == area.end,
            end <= data.len(),
            area_spec(data, area.start, area.end, Seq::empty()) == area_spec(data, offset, end, fields@),
            fields_in_area(data, fields@, area.start, offset),
        decreases end - offset,
    ))]
    while offset < end {
        let code = data[offset];
        offset += 1;
        match code {
            END => return Some((fields, offset - 1)),
            PAD => continue,
            _ if offset < end => {
                let length = data[offset] as usize;
                let start = offset + 1;
                if length > end - start {
                    return None;
                }
                offset = start + length;
                fields.push(Field {
                    code,
                    value: start..offset,
                });
            }
            _ => return None,
        }
    }
    None
}

// Option 82 contains suboptions. The first four-byte Circuit ID determines
// the result; a truncated suboption before it invalidates the lookup.
#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn circuit_at(data: &[u8], lan: [u8; 4], pos: usize) -> bool
        decreases data.len() - pos,
    {
        if pos + 2 > data.len() {
            false
        } else {
            let end = pos + 2 + data[pos + 1] as int;
            if end > data.len() {
                false
            } else if data[pos as int] == 1 && data[pos + 1] == 4 {
                forall|i: int| 0 <= i < 4 ==> data[pos + 2 + i] == lan[i]
            } else {
                circuit_at(data, lan, end as usize)
            }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(found =>
    ensures found == circuit_at(data, lan, 0),
))]
pub fn circuit_matches(data: &[u8], lan: [u8; 4]) -> bool {
    let mut pos = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            pos <= data.len(),
            circuit_at(data, lan, 0) == circuit_at(data, lan, pos),
        decreases data.len() - pos,
    ))]
    while data.len() - pos >= 2 {
        let length = data[pos + 1] as usize;
        let start = pos + 2;
        if length > data.len() - start {
            return false;
        }
        if data[pos] == 1 && length == 4 {
            return data[start] == lan[0]
                && data[start + 1] == lan[1]
                && data[start + 2] == lan[2]
                && data[start + 3] == lan[3];
        }
        pos = start + length;
    }
    false
}
