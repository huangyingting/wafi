//! Loopback addresses for the tests of this workspace.

use std::net::SocketAddr;
use tokio::net::TcpSocket;

/// A loopback address held by a socket that does not listen: connections to
/// it are refused, and no other listener is given the port, for as long as
/// the socket lives. `listen` on the socket starts answering there.
///
/// # Panics
///
/// If no loopback port can be bound.
pub fn reserve_addr() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("a loopback port");
    let addr = socket.local_addr().expect("the bound address");
    (socket, addr)
}

/// An address that refuses connections for the rest of the process's life.
/// A port that is bound, read and released instead can be given to the next
/// test's server.
pub fn refusing_addr() -> SocketAddr {
    let (socket, addr) = reserve_addr();
    // Never closed: the port stays taken.
    std::mem::forget(socket);
    addr
}
