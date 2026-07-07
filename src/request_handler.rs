use async_trait::async_trait;
use std::fmt::Display;

use hickory_server::{
	net::{
		DnsError, NetError,
		runtime::{Time, TokioRuntimeProvider},
	},
	proto::{
		op::{Header, HeaderCounts, Metadata, ResponseCode},
		rr::{Name, RData, Record, RecordType, rdata::AAAA},
	},
	resolver::Resolver,
	server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
	zone_handler::MessageResponseBuilder,
};
use std::{
	net::{Ipv4Addr, Ipv6Addr},
	sync::Arc,
};

use crate::error::Nat64DnsError;

#[derive(Debug)]
enum LookupOutcome {
	Records(Vec<Record>),
	ResponseCode(ResponseCode),
}

#[derive(Clone)]
struct Nat64Qname(Name, Arc<str>);

impl Nat64Qname {
	fn new(name: Name, dns64prefix: &str) -> Result<Self, Nat64DnsError> {
		let tld = name.trim_to(1).to_ascii().to_ascii_lowercase();
		let dns64prefix = normalize_nat64_tld(dns64prefix);
		match tld {
			tld if tld == dns64prefix => Ok(Self(name, dns64prefix.into())),
			_ => Err(Nat64DnsError::NotNat64Tld(tld.into())),
		}
	}
	fn into_name(self) -> Name {
		self.0
	}
	fn as_name(&self) -> &Name {
		&self.0
	}
	fn trim_to(&self, i: usize) -> Self {
		self.as_name()
			.trim_to(i)
			.try_into_nat64_qname(self.1.as_ref())
			.expect("Conversion should only fail if invariants are violated")
	}
	fn to_string(&self) -> String {
		self.as_name()
			.to_string()
			.try_into()
			.expect("Conversion should only fail if invariants are violated")
	}
}
#[allow(private_interfaces)]
pub trait ToNat64Qname {
	fn try_into_nat64_qname(self, dns64prefix: &str) -> Result<Nat64Qname, Nat64DnsError>;
}
#[allow(private_interfaces)]
impl ToNat64Qname for Name {
	fn try_into_nat64_qname(self, dns64prefix: &str) -> Result<Nat64Qname, Nat64DnsError> {
		Nat64Qname::new(self, dns64prefix)
	}
}
impl Display for Nat64Qname {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		self.as_name().fmt(f)
	}
}

pub struct Nat64DnsHandler {
	pub resolver: Resolver<TokioRuntimeProvider>,
	pub nat64_local_prefix: Option<Ipv6Addr>,
	pub nat64_base_prefix: Ipv6Addr,
	pub nat64_tld: Arc<str>,
}

pub fn normalize_nat64_tld(tld: &str) -> String {
	let trimmed = tld.trim().trim_end_matches('.').to_ascii_lowercase();
	format!("{trimmed}.")
}
impl Nat64DnsHandler {
	fn resolve_custom_nat64_name(
		self: &Self,
		qname: Nat64Qname,
	) -> Result<Vec<Record>, Nat64DnsError> {
		let qtld = qname.trim_to(1);
		let nat64_tld = self.nat64_tld.as_ref();
		let prefix = self.nat64_base_prefix;

		debug_assert_eq!(qtld.to_string(), nat64_tld);
		let e =
			Nat64DnsError::ResolverError(format!("Could not resolve nat64 query: {qname}").into());

		let qname_ascii = qname.as_name().to_ascii().to_ascii_lowercase();
		let qname_clean = qname_ascii.trim_end_matches('.');
		let nat64_suffix = nat64_tld.trim_end_matches('.').to_ascii_lowercase();
		let content = qname_clean
			.strip_suffix(&nat64_suffix)
			.and_then(|name| name.strip_suffix('.'))
			.ok_or(e.clone())?;

		let mut parts = content.split('.');
		let ip_field = parts.next().ok_or(e.clone())?;
		let second = parts.next().ok_or(e.clone())?;
		let (site_id_str, customer_id_str) = match (parts.next(), parts.next()) {
			(None, None) => ("0", second),
			(Some(customer), None) => (second, customer),
			_ => return Err(e.clone()),
		};

		let customer_id_str = customer_id_str.strip_prefix('t').unwrap_or(customer_id_str);
		let customer_id = u32::from_str_radix(customer_id_str, 16).map_err(|_| e.clone())?;
		if customer_id > 0xFF_FFFF {
			return Err(e.clone());
		}

		let site_id = u8::from_str_radix(site_id_str, 16).map_err(|_| e.clone())?;
		let ipv4: Ipv4Addr = ip_field.replace('-', ".").parse().map_err(|_| e.clone())?;

		let constructed_suffix =
			((customer_id as u128) << 40) | ((site_id as u128) << 32) | u32::from(ipv4) as u128;
		let ipv6 = with_suffix_bits(prefix, constructed_suffix, 64);
		let answers = vec![aaaa_record(qname.into_name(), ipv6, 5)];

		Ok(answers)
	}
	async fn resolve_upstream_aaaa_or_dns64(
		&self,
		qname: Name,
	) -> Result<LookupOutcome, Nat64DnsError> {
		match self.lookup(qname.clone(), RecordType::AAAA).await? {
			LookupOutcome::Records(records) if !records.is_empty() => {
				Ok(LookupOutcome::Records(records))
			}
			LookupOutcome::Records(_) => self.resolve_upstream_dns64(qname).await,
			response_code @ LookupOutcome::ResponseCode(_) => Ok(response_code),
		}
	}

	async fn resolve_upstream_dns64(&self, qname: Name) -> Result<LookupOutcome, Nat64DnsError> {
		let Some(prefix) = self.nat64_local_prefix else {
			return Ok(LookupOutcome::Records(Vec::new()));
		};

		match self.lookup(qname.clone(), RecordType::A).await? {
			LookupOutcome::Records(records) => {
				let synthesized = records
					.iter()
					.filter_map(|record| match &record.data {
						RData::A(ipv4) => Some(aaaa_record(
							qname.clone(),
							with_suffix_bits(prefix, u32::from(ipv4.0) as u128, 32),
							record.ttl,
						)),
						_ => None,
					})
					.collect();

				Ok(LookupOutcome::Records(synthesized))
			}
			response_code @ LookupOutcome::ResponseCode(_) => Ok(response_code),
		}
	}
	fn fallback_response_info(request: &Request, response_code: ResponseCode) -> ResponseInfo {
		let mut metadata = Metadata::response_from_request(&request.metadata);
		metadata.response_code = response_code;

		Header {
			metadata,
			counts: HeaderCounts::default(),
		}
		.into()
	}
	async fn send_error_response<R: ResponseHandler>(
		self: &Self,
		request: &Request,
		mut response_handle: R,
		response_code: ResponseCode,
	) -> ResponseInfo
//
	{
		let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
			.error_msg(&request.metadata, response_code);

		match response_handle.send_response(response).await {
			Ok(info) => info,
			Err(err) => {
				eprintln!("Error sending error response to {}: {err}", request.src());
				Self::fallback_response_info(request, ResponseCode::ServFail)
			}
		}
	}
	async fn lookup_ip(
		&self,
		name: Name,
		qtype: RecordType,
	) -> Result<LookupOutcome, Nat64DnsError> {
		match qtype {
			RecordType::A => Ok(LookupOutcome::Records(Vec::new())),
			RecordType::AAAA => match name.clone().try_into_nat64_qname(self.nat64_tld.as_ref()) {
				Ok(name) => self
					.resolve_custom_nat64_name(name)
					.map(LookupOutcome::Records),
				Err(_) => self.resolve_upstream_aaaa_or_dns64(name).await,
			},
			_ => Err(Nat64DnsError::EmptyError),
		}
	}

	async fn lookup(&self, name: Name, qtype: RecordType) -> Result<LookupOutcome, Nat64DnsError> {
		match self.resolver.lookup(name, qtype).await {
			Ok(result) => Ok(LookupOutcome::Records(result.answers().into())),
			Err(err) => match response_code_for_lookup_error(&err) {
				Some(ResponseCode::NoError) => Ok(LookupOutcome::Records(Vec::new())),
				Some(response_code) => Ok(LookupOutcome::ResponseCode(response_code)),
				None => Err(err.into()),
			},
		}
	}
}

fn aaaa_record(name: Name, ip: Ipv6Addr, ttl: u32) -> Record {
	Record::from_rdata(name, ttl, RData::AAAA(AAAA(ip)))
}

fn with_suffix_bits(prefix: Ipv6Addr, suffix: u128, suffix_bits: u32) -> Ipv6Addr {
	debug_assert!(suffix_bits <= 128);
	let suffix_mask = if suffix_bits == 128 {
		u128::MAX
	} else {
		(1_u128 << suffix_bits) - 1
	};
	Ipv6Addr::from((prefix.to_bits() & !suffix_mask) | (suffix & suffix_mask))
}

fn response_code_for_lookup_error(err: &NetError) -> Option<ResponseCode> {
	match err {
		NetError::Dns(DnsError::ResponseCode(response_code)) => Some(*response_code),
		NetError::Dns(DnsError::NoRecordsFound(no_records)) => Some(no_records.response_code),
		_ => None,
	}
}
#[async_trait]
impl RequestHandler for Nat64DnsHandler {
	async fn handle_request<R: ResponseHandler, T: Time>(
		&self,
		request: &Request,
		mut response_handle: R,
	) -> ResponseInfo {
		if request.queries.queries().len() != 1 {
			return self
				.send_error_response(request, response_handle, ResponseCode::FormErr)
				.await;
		}
		let Some(query) = request.queries.queries().first() else {
			return self
				.send_error_response(request, response_handle, ResponseCode::FormErr)
				.await;
		};

		let lookup_result = match query.query_type() {
			RecordType::AAAA | RecordType::A => {
				self.lookup_ip(query.name().into(), query.query_type())
					.await
			}
			_ => self.lookup(query.name().into(), query.query_type()).await,
		};

		let response_records = match lookup_result {
			Ok(LookupOutcome::Records(records)) => records,
			Ok(LookupOutcome::ResponseCode(response_code)) => {
				return self
					.send_error_response(request, response_handle, response_code)
					.await;
			}
			Err(e) => {
				eprintln!(
					"Error handling {} query for {} from {}: {e}",
					query.query_type(),
					query.name(),
					request.src()
				);
				return self
					.send_error_response(request, response_handle, ResponseCode::ServFail)
					.await;
			}
		};

		let mut metadata = Metadata::response_from_request(&request.metadata);
		metadata.authoritative = false;
		metadata.recursion_available = true;

		let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref()).build(
			metadata,
			response_records.iter(),
			std::iter::empty::<&Record>(),
			std::iter::empty::<&Record>(),
			std::iter::empty::<&Record>(),
		);

		match response_handle.send_response(response).await {
			Ok(info) => info,
			Err(err) => {
				eprintln!("Error sending response to {}: {err}", request.src());
				Self::fallback_response_info(request, ResponseCode::ServFail)
			}
		}
	}
}

#[cfg(test)]
pub mod tests {
	use super::*;

	fn test_handler() -> Nat64DnsHandler {
		Nat64DnsHandler {
			resolver: Resolver::builder_tokio().unwrap().build().unwrap(),
			nat64_local_prefix: "64:ff9b:1:0:10:500::".parse().ok(),
			nat64_base_prefix: "64:ff9b:1::".parse().unwrap(),
			nat64_tld: "bat64.".into(),
		}
	}

	fn name(labels: Vec<&str>) -> Name {
		Name::from_labels(labels).unwrap()
	}

	fn lookup_records(outcome: LookupOutcome) -> Vec<Record> {
		match outcome {
			LookupOutcome::Records(records) => records,
			other => panic!("expected records, got {other:?}"),
		}
	}

	fn assert_single_aaaa(records: &[Record], expected_ip: Ipv6Addr) {
		assert_eq!(records.len(), 1);
		assert_eq!(records[0].ttl, 5);
		match &records[0].data {
			RData::AAAA(AAAA(ip)) => assert_eq!(*ip, expected_ip),
			other => panic!("expected AAAA record, got {other:?}"),
		}
	}

	#[test]
	fn normalize_nat64_tld_handles_trailing_dot_and_case() {
		assert_eq!(normalize_nat64_tld("nat64"), "nat64.");
		assert_eq!(normalize_nat64_tld("NAT64."), "nat64.");
	}

	#[test]
	fn with_suffix_bits_replaces_existing_suffix_bits() {
		let prefix: Ipv6Addr = "64:ff9b:1:0:ffff:ffff:ffff:ffff".parse().unwrap();
		assert_eq!(
			with_suffix_bits(prefix, 0xc000_0221, 32),
			"64:ff9b:1:0:ffff:ffff:c000:221"
				.parse::<Ipv6Addr>()
				.unwrap()
		);
		assert_eq!(
			with_suffix_bits(prefix, 0x1234_560a_c000_0221, 64),
			"64:ff9b:1:0:1234:560a:c000:221"
				.parse::<Ipv6Addr>()
				.unwrap()
		);
	}

	#[tokio::test]
	async fn custom_name_resolver_handles_customer_without_site_id() {
		let qname = name(vec!["10-0-0-0", "t1000", "bat64"]);
		let records = lookup_records(
			test_handler()
				.lookup_ip(qname, RecordType::AAAA)
				.await
				.unwrap(),
		);

		assert_single_aaaa(&records, "64:ff9b:1:0:10:0:a00:0".parse().unwrap());
	}

	#[test]
	fn custom_name_resolver_handles_site_id_and_plain_customer_id() {
		let handler = test_handler();
		let qname = name(vec!["192-0-2-33", "a", "123456", "bat64"])
			.try_into_nat64_qname("bat64.")
			.unwrap();
		let records = handler.resolve_custom_nat64_name(qname).unwrap();

		assert_single_aaaa(&records, "64:ff9b:1:0:1234:560a:c000:221".parse().unwrap());
	}

	#[test]
	fn nat64_qname_rejects_other_tlds_before_custom_resolution() {
		let result = name(vec!["10-0-0-0", "t1000", "example"]).try_into_nat64_qname("bat64.");

		assert!(
			matches!(result, Err(Nat64DnsError::NotNat64Tld(tld)) if tld.as_ref() == "example.")
		);
	}

	#[test]
	fn nat64_qname_matching_is_case_insensitive() {
		let result = name(vec!["10-0-0-0", "t1000", "BAT64"]).try_into_nat64_qname("bat64.");

		assert!(result.is_ok());
	}

	#[test]
	fn custom_name_resolver_rejects_customer_ids_that_do_not_fit() {
		let handler = test_handler();
		let qname = name(vec!["10-0-0-0", "1000000", "bat64"])
			.try_into_nat64_qname("bat64.")
			.unwrap();
		let err = handler.resolve_custom_nat64_name(qname).unwrap_err();

		assert!(matches!(err, Nat64DnsError::ResolverError(_)));
	}
}
