//! Compare actual daemon batches with an independent, finite TLC oracle.
//! This executable has no kernel privileges or network dependencies.
#![allow(dead_code)] // Only the event path is exercised, not the CLI.

mod check;
mod config;
mod fixtures;
mod kernel;
mod platform;
mod dhcp {
    include!("../../src/dhcp.rs");
    pub fn key(xid: u32, upstream: u32) -> Transaction {
        Transaction {
            xid,
            mac: [xid as u8; 6],
            upstream,
        }
    }
    pub fn client(id: u8) -> Client {
        Client {
            mac: [id; 6],
            identifier: Vec::new(),
        }
    }
}
#[path = "../../src/logging.rs"]
mod logging;
#[path = "../../src/policy.rs"]
mod policy;

mod daemon {
    include!("../../src/daemon.rs");
    include!("driver.rs");
    include!("protocol.rs");
}

fn main() {
    check::check(&std::env::args().nth(1).expect("path to TLC edge file"));
}
