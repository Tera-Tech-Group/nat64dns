use async_trait::async_trait;
use std::fmt::Display;

use hickory_server::{
	net::runtime::{Time, TokioRuntimeProvider},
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

#[derive(Clone)]
struct Nat64Qname(Name, Arc<str>);

impl Nat64Qname {
	fn new(name: Name, dns64prefix: &str) -> Result<Self, Nat64DnsError> {
		let tld = name.trim_to(1).to_ascii();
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
		let ipv6: Ipv6Addr = (prefix.to_bits() | constructed_suffix).into();
		let answers = vec![aaaa_record(qname.into_name(), ipv6, 5)];

		Ok(answers)
	}
	async fn resolve_upstream_dns64(&self, qname: Name) -> Result<Vec<Record>, Nat64DnsError> {
		match self.nat64_local_prefix {
			Some(prefix) => {
				let lookup = self.resolver.lookup(qname.clone(), RecordType::A).await?;

				let synthesized = lookup
					.answers()
					.iter()
					.filter_map(|record| match &record.data {
						RData::A(ipv4) => Some(aaaa_record(
							qname.clone(),
							Ipv6Addr::from(prefix.to_bits() | u32::from(ipv4.0) as u128),
							record.ttl,
						)),
						_ => None,
					})
					.collect();

				Ok(synthesized)
			}
			None => Err(Nat64DnsError::NoLocalPrefix),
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
	async fn lookup_ip(&self, name: Name, qtype: RecordType) -> Result<Vec<Record>, Nat64DnsError> {
		match qtype {
			RecordType::A => Ok(Vec::new()),
			RecordType::AAAA => match name.clone().try_into_nat64_qname(self.nat64_tld.as_ref()) {
				Ok(name) => self.resolve_custom_nat64_name(name),
				Err(_) => self.resolve_upstream_dns64(name).await,
			},
			_ => Err(Nat64DnsError::EmptyError),
		}
	}

	async fn lookup(
		&self,
		name: Name,
		qtype: RecordType,
	) -> Result<Vec<Record>, hickory_server::net::NetError> {
		match self.resolver.lookup(name, qtype).await {
			Ok(result) => Ok(result.answers().into()),
			Err(err) => Err(err),
		}
	}
}

fn aaaa_record(name: Name, ip: Ipv6Addr, ttl: u32) -> Record {
	Record::from_rdata(name, ttl, RData::AAAA(AAAA(ip)))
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

		let mut response_records = vec![];
		match query.query_type() {
			RecordType::AAAA | RecordType::A => {
				match self
					.lookup_ip(query.name().into(), query.query_type())
					.await
				{
					Ok(records) => response_records.extend(records),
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
				}
			}
			_ => match self.lookup(query.name().into(), query.query_type()).await {
				Ok(records) => response_records.extend(records),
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
			},
		}

		let mut metadata = Metadata::response_from_request(&request.metadata);
		metadata.authoritative = true;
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

	fn assert_single_aaaa(records: &[Record], expected_ip: Ipv6Addr) {
		assert_eq!(records.len(), 1);
		assert_eq!(records[0].ttl, 5);
		match &records[0].data {
			RData::AAAA(AAAA(ip)) => assert_eq!(*ip, expected_ip),
			other => panic!("expected AAAA record, got {other:?}"),
		}
	}

	#[tokio::test]
	async fn custom_name_resolver_handles_customer_without_site_id() {
		let qname = name(vec!["10-0-0-0", "t1000", "bat64"]);
		let records = test_handler()
			.lookup_ip(qname, RecordType::AAAA)
			.await
			.unwrap();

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
	fn custom_name_resolver_rejects_customer_ids_that_do_not_fit() {
		let handler = test_handler();
		let qname = name(vec!["10-0-0-0", "1000000", "bat64"])
			.try_into_nat64_qname("bat64.")
			.unwrap();
		let err = handler.resolve_custom_nat64_name(qname).unwrap_err();

		assert!(matches!(err, Nat64DnsError::ResolverError(_)));
	}
}
