//! Linux bindings used at the event loop boundary.
pub use nix::poll::{PollFd, poll};
pub use nix::sys::signalfd::SignalFd;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
pub use std::net::UdpSocket;
use std::net::{Ipv4Addr, SocketAddrV4};
pub use std::os::fd::AsFd;

pub fn open_dhcp(device: &str, port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(device.as_bytes()))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(socket.into())
}
