use std::net::Ipv4Addr;
use std::time::Instant;

#[cfg(test)]
use crate::policy::END;
pub use crate::policy::Kind;
use crate::policy::{Field, Message, PAD, circuit_matches, matches_reply, parse_area};

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
pub const BOOT_REQUEST: u8 = 1;
pub const BOOT_REPLY: u8 = 2;

const OPTIONS: usize = 240;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const MAX_RELAY_SIZE: usize = 1400;
const BROADCAST_FLAG: u8 = 0x80;
const MASK: u8 = 1;
const ROUTER: u8 = 3;
const REQUESTED: u8 = 50;
const OVERLOAD: u8 = 52;
const MSG_TYPE: u8 = 53;
const SERVER_ID: u8 = 54;
const CLIENT_ID: u8 = 61;
const AGENT_INFO: u8 = 82;
const CLASSLESS_ROUTES: u8 = 121;

impl Kind {
    fn parse(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => return None,
        })
    }

    pub fn expects_reply(self) -> bool {
        matches!(self, Self::Discover | Self::Request | Self::Inform)
    }
}

pub struct Packet<'a> {
    data: &'a [u8],
    fields: Vec<Field>,
    main_end: usize,
    pub kind: Kind,
}

impl<'a> Packet<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < OPTIONS || data[1..3] != [1, 6] || data[236..240] != COOKIE {
            return None;
        }
        let (mut fields, main_end) = parse_area(data, OPTIONS..data.len())?;
        let overload = fields.iter().find_map(|field| {
            (field.code == OVERLOAD && field.value.len() == 1).then(|| data[field.value.start])
        });
        // The main area is strict. A malformed overloaded area may be an incorrect server hint.
        for (bit, area) in [(1, 108..236), (2, 44..108)] {
            if overload.is_some_and(|value| value <= 3 && value & bit != 0)
                && let Some((extra, _)) = parse_area(data, area)
            {
                fields.extend(extra);
            }
        }
        let kind = fields.iter().find_map(|field| {
            (field.code == MSG_TYPE && field.value.len() == 1).then(|| data[field.value.start])
        })?;
        Some(Self {
            data,
            fields,
            main_end,
            kind: Kind::parse(kind)?,
        })
    }

    fn values(&self, code: u8) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.fields
            .iter()
            .filter(move |field| field.code == code)
            .map(|field| &self.data[field.value.clone()])
    }

    fn ip(&self, offset: usize) -> Ipv4Addr {
        let bytes: [u8; 4] = self.data[offset..offset + 4].try_into().unwrap();
        Ipv4Addr::from(bytes)
    }

    fn option_ip(&self, code: u8) -> Option<Ipv4Addr> {
        self.values(code)
            .find_map(|value| <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from))
    }

    pub fn op(&self) -> u8 {
        self.data[0]
    }
    pub fn ciaddr(&self) -> Ipv4Addr {
        self.ip(12)
    }
    pub fn yiaddr(&self) -> Ipv4Addr {
        self.ip(16)
    }
    pub fn giaddr(&self) -> Ipv4Addr {
        self.ip(24)
    }
    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.option_ip(SERVER_ID)
    }
    pub fn requested(&self) -> Option<Ipv4Addr> {
        self.option_ip(REQUESTED)
    }
    pub fn broadcast(&self) -> bool {
        self.data[10] & BROADCAST_FLAG != 0
    }

    pub fn is_direct_request(&self) -> bool {
        self.data[3] < 16
            && self.giaddr().is_unspecified()
            && self.values(AGENT_INFO).next().is_none()
    }

    pub fn client(&self) -> Client {
        Client {
            mac: self.data[28..34].try_into().unwrap(),
            identifier: self.values(CLIENT_ID).next().unwrap_or_default().to_vec(),
        }
    }

    pub fn transaction(&self, upstream: u32) -> Transaction {
        Transaction {
            xid: u32::from_be_bytes(self.data[4..8].try_into().unwrap()),
            mac: self.data[28..34].try_into().unwrap(),
            upstream,
        }
    }

    pub fn request_payload(&self, downstream: u32) -> (Vec<u8>, bool) {
        let with_agent = self.data.len() + 8 <= MAX_RELAY_SIZE;
        let mut payload = self.data.to_vec();
        if with_agent {
            let mut agent = [AGENT_INFO, 6, 1, 4, 0, 0, 0, 0];
            agent[4..].copy_from_slice(&downstream.to_le_bytes());
            payload.splice(self.main_end..self.main_end, agent);
        }
        payload[3] += 1;
        // Some upstream servers try to ARP for the client when the flag is clear.
        payload[10] |= BROADCAST_FLAG;
        (payload, with_agent)
    }

    pub fn reply_payload(&self, gateway: Option<Ipv4Addr>) -> Vec<u8> {
        let mut payload = self.data.to_vec();
        if let Some(router) = gateway.and_then(|ip| self.gateway_offset(ip).map(|off| (ip, off))) {
            payload[router.1..router.1 + 4].copy_from_slice(&router.0.octets());
        }
        for field in self
            .fields
            .iter()
            .rev()
            .filter(|field| field.code == AGENT_INFO)
        {
            let option = field.value.start - 2..field.value.end;
            if option.start >= OPTIONS {
                payload.drain(option);
            } else {
                // Keep the BOOTP file/sname fields at their fixed offsets.
                payload[option].fill(PAD);
            }
        }
        payload
    }

    fn gateway_offset(&self, gateway: Ipv4Addr) -> Option<usize> {
        let client = if self.yiaddr().is_unspecified() {
            self.ciaddr()
        } else {
            self.yiaddr()
        };
        if !is_unicast(gateway)
            || !is_unicast(client)
            || client == gateway
            || self.values(CLASSLESS_ROUTES).next().is_some()
        {
            return None;
        }
        let mask = u32::from_be_bytes(self.values(MASK).last()?.try_into().ok()?);
        let prefix = mask.leading_ones();
        if prefix == 0 || mask != u32::MAX << (32 - prefix) {
            return None;
        }
        let network = u32::from(client) & mask;
        let gateway = u32::from(gateway);
        if gateway & mask != network
            || (prefix < 31 && (gateway == network || gateway == network | !mask))
        {
            return None;
        }
        let router = &self.fields.iter().find(|field| field.code == ROUTER)?.value;
        (router.len() >= 4 && router.len() % 4 == 0).then_some(router.start)
    }
}

pub fn is_unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub mac: [u8; 6],
    identifier: Vec<u8>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct Transaction {
    xid: u32,
    mac: [u8; 6],
    pub upstream: u32,
}

pub struct Pending {
    pub downstream: u32,
    pub client: Client,
    pub kind: Kind,
    pub giaddr: Ipv4Addr,
    pub server: Option<Ipv4Addr>,
    pub address: Option<Ipv4Addr>,
    pub expires: Instant,
}

impl Pending {
    pub fn matches(&self, packet: &Packet<'_>, now: Instant) -> bool {
        let request = Message {
            kind: self.kind,
            giaddr: self.giaddr.into(),
            server: self.server.map(u32::from),
            address: self.address.filter(|&ip| is_unicast(ip)).map(u32::from),
        };
        let assigned = packet.yiaddr();
        let reply = Message {
            kind: packet.kind,
            giaddr: packet.giaddr().into(),
            server: packet.server_id().map(u32::from),
            address: is_unicast(assigned).then_some(assigned.into()),
        };
        if !matches_reply(request, reply, now >= self.expires) {
            return false;
        }
        let id = packet.values(CLIENT_ID).next().unwrap_or_default();
        (self.client.identifier.is_empty() || id.is_empty() || self.client.identifier == id)
            && packet
                .values(AGENT_INFO)
                .all(|option| circuit_matches(option, self.downstream.to_le_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn message(kind: Kind, extra: &[u8]) -> Vec<u8> {
        let mut data = vec![0; OPTIONS];
        data[0..3].copy_from_slice(&[BOOT_REPLY, 1, 6]);
        data[4..8].copy_from_slice(&42u32.to_be_bytes());
        data[16..20].copy_from_slice(&[192, 0, 2, 70]);
        data[28..34].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        data[236..240].copy_from_slice(&COOKIE);
        data.extend([MSG_TYPE, 1, kind as u8]);
        data.extend(extra);
        data.extend([END, PAD, PAD]);
        data
    }

    #[test]
    fn parse_requires_complete_header_and_options() {
        let mut data = message(Kind::Ack, &[PAD, SERVER_ID, 4, 192, 0, 2, 2]);
        assert_eq!(
            Packet::parse(&data).unwrap().server_id(),
            Some("192.0.2.2".parse().unwrap())
        );
        for size in 0..OPTIONS {
            assert!(Packet::parse(&data[..size]).is_none());
        }
        data.splice(OPTIONS + 3.., [SERVER_ID, 4, 192, 0]);
        assert!(Packet::parse(&data).is_none());
        data.truncate(OPTIONS + 3);
        assert!(Packet::parse(&data).is_none());
    }

    #[test]
    fn option_values_must_fit_before_the_end_of_their_area() {
        let data = [PAD, SERVER_ID, 2, 7, 8, END, PAD];
        assert!(parse_area(&data, 1..5).is_none());
        assert!(parse_area(&data, 1..4).is_none());
        assert!(parse_area(&data, 1..usize::MAX).is_none());
        let (fields, end) = parse_area(&data, 1..6).unwrap();
        assert_eq!(end, 5);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].value, 3..5);
    }

    #[test]
    fn option_area_preserves_every_field_until_the_first_end_code() {
        let data = [
            END, PAD, 42, 2, END, PAD, PAD, 42, 0, 43, 1, 7, END, 44, 0, END,
        ];
        let (fields, stop) = parse_area(&data, 1..data.len()).unwrap();
        assert_eq!(stop, 12);
        let values: Vec<_> = fields.into_iter().map(|f| (f.code, f.value)).collect();
        assert_eq!(values, [(42, 4..6), (42, 9..9), (43, 11..12)]);
        // The END inside the first value cannot terminate a shorter area.
        assert!(parse_area(&data, 1..stop).is_none());
    }

    #[test]
    fn empty_option_list_still_requires_an_end_code() {
        let data = [PAD, PAD, END];
        let (fields, stop) = parse_area(&data, 0..data.len()).unwrap();
        assert!(fields.is_empty());
        assert_eq!(stop, 2);
        assert!(parse_area(&data, 0..2).is_none());
        assert!(parse_area(&data, 2..2).is_none());
    }

    #[test]
    fn circuit_id_uses_the_first_complete_four_byte_id() {
        let lan = 0x01020304u32.to_le_bytes();
        let valid = [1, 4, 4, 3, 2, 1];
        for size in 0..valid.len() {
            assert!(!circuit_matches(&valid[..size], lan));
        }
        assert!(circuit_matches(&[2, 0, 1, 1, 9, 1, 4, 4, 3, 2, 1], lan));
        assert!(!circuit_matches(&[2, 9, 1, 4, 4, 3, 2, 1], lan));
        assert!(!circuit_matches(&[1, 4, 0, 0, 0, 0, 1, 4, 4, 3, 2, 1], lan));
    }

    #[test]
    fn honors_file_and_sname_overload_and_skips_a_bogus_hint() {
        let mut data = message(Kind::Ack, &[OVERLOAD, 1, 3]);
        data[44..49].copy_from_slice(&[CLIENT_ID, 2, 7, 8, END]);
        data[108..115].copy_from_slice(&[SERVER_ID, 4, 192, 0, 2, 2, END]);
        let packet = Packet::parse(&data).unwrap();
        assert_eq!(packet.client().identifier, [7, 8]);
        assert_eq!(packet.server_id(), Some("192.0.2.2".parse().unwrap()));
        data[114] = PAD;
        let packet = Packet::parse(&data).unwrap();
        assert_eq!(packet.server_id(), None);
        assert_eq!(packet.client().identifier, [7, 8]);
    }

    #[test]
    fn inserts_and_strips_agent_info_preserving_padding() {
        let original = message(Kind::Request, &[PAD]);
        let packet = Packet::parse(&original).unwrap();
        let (relayed, inserted) = packet.request_payload(0x01020304);
        assert!(inserted);
        assert_eq!(
            &relayed[OPTIONS + 4..OPTIONS + 12],
            &[AGENT_INFO, 6, 1, 4, 4, 3, 2, 1]
        );
        assert_eq!(relayed[3], 1);
        assert!(Packet::parse(&relayed).unwrap().broadcast());
        let cleaned = Packet::parse(&relayed).unwrap().reply_payload(None);
        assert_eq!(&cleaned[OPTIONS..], &original[OPTIONS..]);
        let mut oversized = original;
        oversized.resize(MAX_RELAY_SIZE, PAD);
        let (payload, inserted) = Packet::parse(&oversized).unwrap().request_payload(1);
        assert!(!inserted);
        assert_eq!(payload.len(), oversized.len());
    }

    #[test]
    fn rewrites_only_a_usable_gateway_and_keeps_classless_routes() {
        let routers = [
            MASK, 4, 255, 255, 255, 0, ROUTER, 8, 192, 0, 2, 254, 192, 0, 2, 253,
        ];
        let data = message(Kind::Ack, &routers);
        let packet = Packet::parse(&data).unwrap();
        for address in ["192.0.2.0", "192.0.2.255", "192.0.2.70", "192.0.3.1"] {
            assert_eq!(packet.reply_payload(Some(address.parse().unwrap())), data);
        }
        let rewritten = packet.reply_payload(Some("192.0.2.1".parse().unwrap()));
        assert_eq!(
            Packet::parse(&rewritten).unwrap().values(ROUTER).next(),
            Some(&[192, 0, 2, 1, 192, 0, 2, 253][..])
        );
        let data = message(
            Kind::Ack,
            &[routers.as_slice(), &[CLASSLESS_ROUTES, 0]].concat(),
        );
        assert_eq!(
            Packet::parse(&data)
                .unwrap()
                .reply_payload(Some("192.0.2.1".parse().unwrap())),
            data
        );
    }

    #[test]
    fn reply_must_match_the_active_request_and_any_echoed_agent_info() {
        let now = Instant::now();
        let base = [SERVER_ID, 4, 192, 0, 2, 2, CLIENT_ID, 1, 7];
        let data = message(Kind::Ack, &base);
        let packet = Packet::parse(&data).unwrap();
        let request = Pending {
            downstream: 8,
            client: packet.client(),
            kind: Kind::Request,
            giaddr: "192.0.2.1".parse().unwrap(),
            server: packet.server_id(),
            address: Some(packet.yiaddr()),
            expires: now + Duration::from_secs(1),
        };
        assert!(request.matches(&packet, now));
        assert!(!request.matches(&packet, request.expires));
        for (id, valid) in [(8, true), (9, false)] {
            let data = message(
                Kind::Ack,
                &[
                    base.as_slice(),
                    &[AGENT_INFO, 9, 2, 1, 0, 1, 4, id, 0, 0, 0],
                ]
                .concat(),
            );
            assert_eq!(request.matches(&Packet::parse(&data).unwrap(), now), valid);
        }
        for (offset, byte) in [(16, 198), (24, 198), (OPTIONS + 5, 198), (OPTIONS + 11, 9)] {
            let mut wrong = data.clone();
            wrong[offset] = byte;
            assert!(!request.matches(&Packet::parse(&wrong).unwrap(), now));
        }
    }
}
