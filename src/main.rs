use clap::Parser;
use get_if_addrs::{IfAddr, get_if_addrs};
use hickory_server::Server;
use hickory_server::resolver::Resolver;
use std::{
	net::{Ipv6Addr, SocketAddrV6},
	path::{Path, PathBuf},
	str::FromStr,
};
use tokio::net::UdpSocket;
mod error;
mod request_handler;
use error::Nat64DnsError;
use request_handler::Nat64DnsHandler;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
	#[arg(short, long, default_value = "tailscale0")]
	interface: String,
	#[arg(
		id = "listening port",
		short = 'p',
		long = "port",
		default_value = "53"
	)]
	port: u16,
	#[arg(long = "prefix", default_value = "64:ff9b:1::")]
	base_prefix: Ipv6Addr,
	#[arg(
		id = "Prefix file",
		long = "config",
		default_value = "/etc/tayga/default.conf"
	)]
	nat64_prefix_file: PathBuf,
	#[arg(id = "nat64 TLD", long = "tld", default_value = "nat64")]
	nat64_tld: String,
}

#[tokio::main]
async fn main() -> Result<(), Nat64DnsError> {
	let args = Args::parse();
	let resolver = Resolver::builder_tokio().unwrap().build().unwrap();

	let handler = Nat64DnsHandler {
		resolver: resolver,
		nat64_local_prefix: load_nat64_prefix(&args.nat64_prefix_file).await,
		nat64_base_prefix: args.base_prefix,
		nat64_tld: (args.nat64_tld + ".").into(),
	};

	let mut server = Server::new(handler);

	let listen_ips = get_interface_ipv6_addrs(&args.interface)?;
	if listen_ips.is_empty() {
		eprintln!("No IPv6 addresses found on {}. Exiting.", &args.interface);
		return Ok(());
	}
	for ip in listen_ips.into_iter() {
		let socket = SocketAddrV6::new(ip, args.port, 0, 0);
		match UdpSocket::bind(socket).await {
			Ok(socket) => {
				server.register_socket(socket);
			}
			Err(err) => {
				eprintln!("Failed to bind {ip}: {err}");
			}
		}
	}
	println!("DNS Server is running.");
	server.block_until_done().await?;

	Ok(())
}

fn get_interface_ipv6_addrs(iface_name: &str) -> Result<Vec<Ipv6Addr>, Nat64DnsError> {
	let mut ips = Vec::new();
	let mut found_iface = false;

	for iface in get_if_addrs()? {
		if iface.name != iface_name {
			continue;
		}

		found_iface = true;

		if let IfAddr::V6(v6) = iface.addr {
			ips.push(v6.ip);
		}
	}

	if !found_iface {
		eprintln!("Interface {iface_name} not found.");
	}

	Ok(ips)
}

async fn load_nat64_prefix(path: &Path) -> Option<Ipv6Addr> {
	let contents = match tokio::fs::read_to_string(path).await {
		Ok(contents) => contents,
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
			eprintln!("NAT64 prefix file not found");
			return None;
		}
		Err(err) => {
			eprintln!("Failed to read NAT64 prefix file: {err}");
			return None;
		}
	};

	let Some(line) = contents
		.lines()
		.filter(|line| line.starts_with("prefix"))
		.last()
	else {
		eprintln!(
			"Could not find NAT64 prefix line in config file. Local DNS64 resolution will not be available."
		);
		return None;
	};

	// Extract the IP part from the line (e.g., if the line is "prefix 64:ff9b::")
	// This splits by whitespace and takes the second element.
	let Some(ip_str) = line.split_whitespace().nth(1) else {
		eprintln!("NAT64 prefix line is malformed (expected 'prefix <ip>')");
		return None;
	};

	let ip_str_clean = ip_str.split('/').next().unwrap_or(ip_str);

	let Ok(prefix) = Ipv6Addr::from_str(ip_str_clean) else {
		eprintln!(
			"Could not parse NAT64 prefix config file. Local DNS64 resolution will not be available."
		);
		return None;
	};
	Some(prefix)
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::time::{SystemTime, UNIX_EPOCH};

	fn temp_config_path(test_name: &str) -> PathBuf {
		let nanos = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.unwrap()
			.as_nanos();
		std::env::temp_dir().join(format!(
			"nat64dns-{test_name}-{}-{nanos}.conf",
			std::process::id()
		))
	}

	#[tokio::test]
	async fn load_nat64_prefix_reads_tayga_prefix_and_ignores_other_directives() {
		let path = temp_config_path("tayga-prefix");
		tokio::fs::write(
			&path,
			concat!(
				"tun-device nat64\n",
				"ipv4-addr 172.16.64.1\n",
				"prefix 64:ff9b:1:0:10:500::/96\n",
				"wkpf-strict no\n",
				"dynamic-pool 172.16.64.0/24\n",
			),
		)
		.await
		.unwrap();

		let prefix = load_nat64_prefix(&path).await;
		let _ = tokio::fs::remove_file(path).await;

		assert_eq!(prefix, Some("64:ff9b:1:0:10:500::".parse().unwrap()));
	}

	#[tokio::test]
	async fn load_nat64_prefix_returns_none_for_missing_or_malformed_prefix() {
		let missing_path = temp_config_path("missing");
		assert_eq!(load_nat64_prefix(&missing_path).await, None);

		let malformed_path = temp_config_path("malformed");
		tokio::fs::write(&malformed_path, "prefix\n").await.unwrap();

		let prefix = load_nat64_prefix(&malformed_path).await;
		let _ = tokio::fs::remove_file(malformed_path).await;

		assert_eq!(prefix, None);
	}
}
