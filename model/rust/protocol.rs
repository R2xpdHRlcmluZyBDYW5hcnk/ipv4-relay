fn initial_protocol(_: &Daemon) -> f::Protocol {
    f::Protocol::default()
}

fn request(id: u8, lan: u32, expires: Instant) -> Pending {
    Pending {
        downstream: lan,
        client: dhcp::client(id),
        kind: Kind::Request,
        giaddr: f::gateway(),
        server: None,
        address: None,
        expires,
    }
}
fn restore_protocol(d: &mut Daemon, p: &f::Protocol) {
    for k in 1..=3 {
        let slot = p.table[(k - 1) as usize];
        if slot == 0 {
            continue;
        }
        let expires = if slot > 2 { due() } else { later() };
        let lan = u32::from((slot - 1) % 2 + 1);
        d.pending
            .insert(f::key(k), request(f::client_id(k), lan, expires));
    }
    if p.lease != 0 {
        d.mirrored.insert(f::lease(), Some(dhcp::client(p.lease)));
    }
}

fn project_protocol(d: &Daemon) -> f::Protocol {
    let now = Instant::now();
    let table = std::array::from_fn(|i| {
        d.pending.get(&f::key(i as u32 + 1)).map_or(0, |rec| {
            assert!(matches!(rec.downstream, 1 | 2));
            rec.downstream as u8 + if now >= rec.expires { 2 } else { 0 }
        })
    });
    let lease = d
        .mirrored
        .get(&f::lease())
        .and_then(Option::as_ref)
        .map_or(0, |client| client.mac[0]);
    f::Protocol { table, lease }
}

fn dispatch_packet(d: &mut Daemon, m: &Value, current: bool) {
    let op = m["op"].as_str().unwrap();
    let key = m["key"].as_u64().unwrap_or(1) as u32;
    let client = m["client"].as_u64().map_or(f::client_id(key), |n| n as u8);
    let incoming = matches!(op, "request" | "sendFail" | "release" | "invalid");
    let index = if incoming {
        m["lan"].as_u64().unwrap_or(1) as u32
    } else {
        f::wan(key)
    };
    // Requests model one eligible upstream per send. The other WAN has
    // no usable source address for this send. Release models owner removal.
    if incoming {
        for i in [3, 4] {
            d.interfaces
                .get_mut(&format!("if{i}"))
                .unwrap()
                .info
                .address = (i == f::wan(key) && op != "release").then(f::gateway);
        }
    }
    if current && matches!(op, "request" | "sendFail") {
        // Keep the real 4096-slot limit. Occupy all but two slots with
        // unrelated live transactions, outside the three projected keys.
        let expires = later();
        d.pending.reserve(MAX_PENDING - 2);
        for i in 0..MAX_PENDING - 2 {
            d.pending
                .insert(dhcp::key(100 + i as u32, 3), request(9, 1, expires));
        }
    }
    if op == "offer"
        && let Some(req) = d.pending.get_mut(&f::key(key))
    {
        req.kind = Kind::Discover;
    }
    with_io(|io| {
        io.send_failed = matches!(op, "sendFail" | "ackFail");
        io.port = if incoming { 68 } else { 67 };
        io.data = Some(f::frame(op, client));
    });
    let mut ready = if listener(d, index).is_some() {
        poll_one(d, (index, 67))
    } else {
        Ready::Packet {
            name: format!("if{index}"),
            generation: RETIRED,
            client_port: false,
        }
    };
    if !current && let Ready::Packet { generation, .. } = &mut ready {
        *generation = RETIRED;
    }
    assert!(d.process_batch(vec![ready]).unwrap());
    assert_eq!(
        with_io(|io| io.data.is_none()),
        current,
        "stale descriptor read"
    );
    if current && matches!(op, "request" | "sendFail") {
        let projected = (1..=3)
            .filter(|&k| d.pending.contains_key(&f::key(k)))
            .count();
        assert_eq!(d.pending.len(), MAX_PENDING - 2 + projected);
        if let Some((dst, ..)) = with_io(|io| io.sent.first().copied()) {
            assert_eq!(dst, f::wan(key));
        }
    }
}

fn effect() -> Value {
    with_io(|io| match io.sent.as_slice() {
        [] => f::silent(),
        [(3 | 4, 67, 1)] => Value::from(3),
        [(id @ (1 | 2), 68, 2)] => Value::from(*id),
        other => panic!("unexpected egress {other:?}"),
    })
}
fn fire_timer(d: &mut Daemon, key: &Value) {
    // Expiry is a change in the clock observation, not a table deletion.
    if let Some(p) = d.pending.get_mut(&f::key(key.as_u64().unwrap() as u32)) {
        p.expires = due();
    }
}
