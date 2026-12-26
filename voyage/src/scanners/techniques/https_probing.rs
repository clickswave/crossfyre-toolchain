use crate::scanners::active_scan::NegativeResult;

/// Probe `domain` at each of `targets`, a port and the URL that goes to it, which the
/// caller has checked with [`crate::fence::url_to`].
pub async fn execute(
    reqwest_client: &transport::Client,
    domain: &str,
    targets: &[(u16, String)],
) -> Result<(), Vec<NegativeResult>> {
    let mut negatives = vec![];
    for (port, url) in targets {
        let cap = transport::limit::admit_url(url).await;
        let request = transport::limit::carry(reqwest_client.get(url.as_str()), &cap)
            .send()
            .await;
        match request {
            Ok(_) => return Ok(()),
            Err(e) => match e.is_timeout() {
                true => negatives.push(NegativeResult {
                    level: "info".to_string(),
                    description: format!("HTTPS request timeout for {domain}:{port} {e}"),
                    failed: None,
                }),
                false => negatives.push(NegativeResult {
                    level: "info".to_string(),
                    description: format!("HTTPS request failed for {domain}:{port} {e}"),
                    failed: None,
                }),
            },
        }
    }
    Err(negatives)
}
