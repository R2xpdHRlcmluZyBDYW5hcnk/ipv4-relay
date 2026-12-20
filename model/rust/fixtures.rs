use crate::{dhcp, kernel::NeighborKey};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::Ipv4Addr;

pub const INTERFACES: &[u32] = &[1, 2, 3, 4];
#[derive(Clone, Debug, Hash, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    pub table: [u8; 3],
    pub lease: u8,
}
pub fn peer() -> NeighborKey {
    NeighborKey {
        index: 1,
        address: Ipv4Addr::new(192, 0, 2, 44),
    }
}
pub fn lease() -> NeighborKey {
    NeighborKey {
        index: 1,
        address: Ipv4Addr::new(192, 0, 2, 70),
    }
}
pub fn gateway() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 1)
}
pub fn client_id(k: u32) -> u8 {
    if k == 3 { 2 } else { 1 }
}
pub fn wan(k: u32) -> u32 {
    if k == 2 { 4 } else { 3 }
}
pub fn key(k: u32) -> dhcp::Transaction {
    dhcp::key(client_id(k).into(), wan(k))
}
pub fn silent() -> Value {
    json!(0)
}
pub fn inputs(queued: bool) -> Vec<Value> {
    let mut events = Vec::new();
    for key in 1..=3 {
        events.push(json!(["timer", key]));
        if !queued {
            continue;
        }
        for op in ["offer", "ack", "nak", "mismatch", "ackFail"] {
            events.push(json!(["packet",{"op":op,"key":key}]));
        }
        for op in ["request", "sendFail"] {
            for lan in 1..=2 {
                events.push(json!(["packet",{"op":op,"key":key,"lan":lan}]));
            }
        }
    }
    if queued {
        for client in 1..=2 {
            events.push(json!(["packet",{"op":"release","client":client}]));
        }
        events.push(json!(["packet",{"op":"invalid"}]));
    }
    events
}

pub fn frame(op: &str, id: u8) -> Vec<u8> {
    let kind = match op {
        "request" | "sendFail" => 3,
        "offer" => 2,
        "ack" | "ackFail" | "mismatch" => 5,
        "nak" => 6,
        "release" => 7,
        "invalid" => return vec![0],
        _ => unreachable!(),
    };
    let mut bytes = vec![0; 240];
    bytes[..3].copy_from_slice(&[if matches!(kind, 3 | 7) { 1 } else { 2 }, 1, 6]);
    bytes[4..8].copy_from_slice(&u32::from(id).to_be_bytes());
    bytes[28..34].fill(id);
    bytes[16..20].copy_from_slice(&lease().address.octets());
    if op == "release" {
        bytes[12..16].copy_from_slice(&lease().address.octets());
    }
    if op == "mismatch" {
        bytes[24..28].copy_from_slice(&[192, 0, 2, 250]);
    }
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bytes.extend([53, 1, kind, 255]);
    bytes
}
