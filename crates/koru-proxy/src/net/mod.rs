//! Connections: listeners and their limits, TLS pass-through and timeouts, TCP and UDP ports, the PROXY protocol, upgrading without dropping connections, and koru's own health probe.

pub mod health;
pub mod ja4;
pub mod listeners;
pub mod proxyproto;
pub mod stream;
pub mod udp;
pub mod upgrade;
