//! Where requests go: the upstreams of a site, how they share requests, retries, name resolution, and the small HTTP client koru itself uses.

pub mod balance;
pub mod client;
pub mod pool;
pub mod resolve;
pub mod retry;
