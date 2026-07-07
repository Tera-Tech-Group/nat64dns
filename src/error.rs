use hickory_server::net::NetError;
use std::error::Error;
use std::fmt::Display;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum Nat64DnsError {
	ResolverError(Arc<str>),
	HickoryNetError(NetError),
	ParseAddrError(std::net::AddrParseError),
	StdIoError(Arc<std::io::Error>),
	NotNat64Tld(Arc<str>),
	NoListenAddresses(Arc<str>),
	NoBoundSockets(Arc<str>),
	EmptyError,
}
impl Error for Nat64DnsError {}
impl From<NetError> for Nat64DnsError {
	fn from(error: NetError) -> Self {
		Self::HickoryNetError(error)
	}
}
impl From<std::io::Error> for Nat64DnsError {
	fn from(error: std::io::Error) -> Self {
		Self::StdIoError(Arc::new(error))
	}
}
impl From<std::net::AddrParseError> for Nat64DnsError {
	fn from(error: std::net::AddrParseError) -> Self {
		Self::ParseAddrError(error)
	}
}

impl Display for Nat64DnsError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::ResolverError(e) => write!(f, "DNS resolver error: {e}"),
			Self::HickoryNetError(e) => e.fmt(f),
			Self::ParseAddrError(e) => write!(f, "Failed to parse IP address: {e}"),
			Self::StdIoError(e) => write!(f, "I/O error: {e}"),
			Self::NotNat64Tld(e) => write!(f, "The top-level domain {e} is not a valid NAT64 TLD"),
			Self::NoListenAddresses(iface) => {
				write!(f, "No IPv6 listen addresses found on {iface}")
			}
			Self::NoBoundSockets(iface) => {
				write!(f, "Failed to bind any IPv6 listen sockets on {iface}")
			}
			Self::EmptyError => f.write_str("No DNS records found for the query"),
		}
	}
}
