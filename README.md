# ipv4-relay

A lightweight Linux IPv4 relay daemon (DHCPv4 / ARP relay), written in Rust. Releases ship a statically linked binary for amd64 and arm64 with no external runtime dependencies.

Downstream (LAN) clients obtain IPv4 addresses from an upstream (WAN) DHCP server through the relay. The relay broadcasts requests on the upstream interface, so no server address needs to be configured, and uses proxy ARP and host routes to provide bidirectional connectivity.

## Features

- **DHCPv4 relay** (RFC 1542/2131/3046)
  - Receives client DHCP broadcasts on downstream interfaces, sets `giaddr`, adds an Option 82 circuit-id, and rebroadcasts the requests on the upstream interface.
  - Matches upstream replies to forwarded DHCP requests and sends them only to the original downstream interface. Replies can be routed even if the server does not echo Option 82. When the server echoes it, the relay validates the circuit-id and removes the option.
  - Learns clients from matching DHCPACK messages and installs proxy ARP entries and `/32` host routes. Cleans up these entries when it receives a RELEASE or DECLINE from the recorded lease holder.
  - Removes stale entries in response to neighbor table events and through periodic cleanup.
  - Rewrites the preferred gateway in Option 3 to the downstream interface address when that address is directly reachable on the client's link according to the subnet mask in the reply. Preserves the server's gateway and route options if no usable mask is available or the upstream server supplies Option 121.
- **ARP relay (proxy ARP)**
  - Answers upstream ARP requests for client addresses and downstream ARP requests for upstream addresses on their behalf.
  - Sets IPv4 `proxy_delay=0` on active upstream interfaces so their ARP replies can reach the DHCP server before its address checks finish.
- **Hot reload**: `SIGHUP` reloads the configuration. If reading or validating the configuration, or binding a required DHCP port, fails, the relay keeps the active configuration and logs the error. Interface additions, removals, and address changes are tracked automatically through netlink.
- **Non-root operation**: Uses systemd `DynamicUser` and `AmbientCapabilities`, requiring only `CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE`.

## Build

```sh
cargo build --locked --release
```

To build a static binary and a Debian package for an ARM64 router on Linux or WSL:

```sh
rustup target add aarch64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --locked --release --target aarch64-unknown-linux-musl
sh tools/build_deb.sh 0.2.4 arm64 target/aarch64-unknown-linux-musl/release/ipv4-relay \
  ipv4-relay_0.2.4_linux_arm64.deb
```

## Usage

```sh
ipv4-relay -c /etc/ipv4-relay/config.json [-l 0..7] [-f]
```

- `-c`: Path to the JSON configuration file (required).
- `-l`: Log level from 0 to 7 (default: 4, warning).
- `-f`: Log to stderr instead of syslog.

Example configuration (see [config.json.example](config.json.example)):

```json
{
  "interfaces": {
    "lan": { "ifname": "eth1", "arpproxy_routing": true },
    "wan": { "ifname": "eth0", "master": true, "arpproxy_routing": true }
  }
}
```

- `master: true`: Marks the upstream interface (the side that receives server replies).
- `arpproxy_routing`: Installs `/32` host routes for learned clients.

### systemd

Install the `.deb` for your architecture with `sudo dpkg -i path/to/ipv4-relay.deb`. For an upgrade, keep the existing configuration when prompted and run `sudo systemctl restart ipv4-relay` to start the new version.

For an initial manual installation, copy the binary, service unit, and example configuration:

```sh
install -m 755 ipv4-relay /usr/sbin/
install -m 644 ipv4-relay.service /usr/lib/systemd/system/
install -Dm 644 config.json.example /etc/ipv4-relay/config.json
```

Set `interfaces.lan.ifname` and `interfaces.wan.ifname` in `/etc/ipv4-relay/config.json` to the actual downstream and upstream interface names, respectively, then start the service:

```sh
systemctl enable --now ipv4-relay
```

## Notes

- Do not run another DHCPv4 server (such as kea-dhcp4) on the same host listening on the same interfaces, as it will conflict on port 67.
- Clients receive addresses from the upstream subnet. If the upstream network has NAT or firewall rules, adjust them to allow traffic from that subnet.
- Downstream DHCP clients must be directly connected. The upstream link should receive leases from a trusted DHCP server; DHCP itself does not authenticate servers.

## Regression Tests

Run `cargo test --locked` on Linux. The network regression tests require Python 3, iproute2, util-linux, and permission to create network namespaces. The script creates virtual interfaces in an isolated namespace and starts the compiled binary.

```sh
cargo build --locked
sudo python3 tools/test_relay_linux.py target/debug/ipv4-relay
```

## Daemon model checking

Run `sh tools/check_model.sh` on Linux or WSL with stable Rust, Java 21,
curl and sha256sum. TLC checks safety and progress in the
[finite TLA+ model](model/README.md). The same command exports its reachable
transitions and compares each one with the production Rust event handlers
using scripted I/O. A missing input, different projected state or unexpected
packet effect fails the check. This covers representative concrete inputs
within the documented bounds. The kernel, arbitrary concrete histories and
Rust liveness remain outside the guarantee.

The **Daemon model** workflow runs both checks on pushes to main, pull
requests and manual dispatch. Releases require these checks, Verus and the
builds with regression tests.

## Verus verification

Run `sh tools/verify.sh` on x86-64 Linux or WSL with rustup, curl, unzip and
sha256sum installed. The script checks the SHA-256 of the pinned Verus release
and installs its Rust toolchain through rustup. To use an existing installation,
run `VERUS=/absolute/path/to/verus sh tools/verify.sh`. Normal Cargo builds
need no Verus dependencies.

Verus checks the production functions in [src/policy.rs](src/policy.rs).
The contracts cover transaction admission by LAN and available capacity,
reply matching on normalized DHCP fields and expiry, and the first four-byte
Circuit ID in each Option 82. For each option area, Verus proves that parsing
succeeds exactly when the reference grammar reaches an END code within bounds.
It checks the complete ordered list of option codes and value ranges, including
duplicates and empty values, and the position of that first END code. The daemon
supplies the live transaction, clock and normalized addresses. Packet dispatch,
client identifier comparisons, map updates and kernel operations remain
outside the proof. Keep running the regression tests above.

Use **Actions → Verus → Run workflow** for a standalone check. Pushing a
`v*` tag runs Verus once alongside both builds and the daemon model check.

## Project Structure

```
src/main.rs    Command-line interface and process entry point
src/daemon.rs  Relay event loop, DHCP transactions, and proxy ARP lifecycle
src/dhcp.rs    DHCPv4 wire formats and reply validation
src/policy.rs  Verified DHCPv4 parsing and transaction decisions
src/kernel.rs  Netlink messages and Linux proxy ARP settings
```

## License

[MIT](LICENSE)
