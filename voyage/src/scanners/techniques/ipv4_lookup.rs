use crate::scanners::active_scan::NegativeResult;
use crate::scanners::wildcard::Family;
use hickory_resolver::lookup::Lookup;

pub async fn execute(
    resolver: &hickory_resolver::TokioResolver,
    domain: &String,
) -> Result<Lookup, NegativeResult> {
    let ipv4_lookup = Family::V4.lookup(resolver, domain).await;
    ipv4_lookup.map_err(|e| match e.is_no_records_found() {
        true => NegativeResult {
            level: "info".to_string(),
            description: format!("No IPv4 addresses found for {domain}"),
            failed: None,
        },
        false => NegativeResult {
            level: "info".to_string(),
            description: format!("IPv4 lookup error for {domain}: {e}"),
            failed: Some(e.to_string()),
        },
    })
}
