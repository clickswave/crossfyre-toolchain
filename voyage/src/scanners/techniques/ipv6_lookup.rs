use crate::scanners::active_scan::NegativeResult;
use crate::scanners::wildcard::Family;
use hickory_resolver::lookup::Lookup;

pub async fn execute(
    resolver: &hickory_resolver::TokioResolver,
    domain: &String,
) -> Result<Lookup, NegativeResult> {
    let ipv6_lookup = Family::V6.lookup(resolver, domain).await;
    ipv6_lookup.map_err(|e| match e.is_no_records_found() {
        true => NegativeResult {
            level: "info".to_string(),
            description: format!("No IPv6 addresses found for {domain}"),
            failed: None,
        },
        false => NegativeResult {
            level: "info".to_string(),
            description: format!("IPv6 lookup error for {domain}: {e}"),
            failed: Some(e.to_string()),
        },
    })
}
