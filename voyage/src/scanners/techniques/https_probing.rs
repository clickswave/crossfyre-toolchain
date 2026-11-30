use crate::scanners::active_scan::NegativeResult;

pub async fn execute(
    reqwest_client: &transport::Client,
    domain: &String,
    ports: &[u16],
) -> Result<(), Vec<NegativeResult>> {
    let mut negatives = vec![];
    for port in ports {
        let url = format!("https://{domain}:{port}");
        let cap = transport::limit::admit_url(&url).await;
        let request = transport::limit::carry(reqwest_client.get(url), &cap)
            .send()
            .await;
        match request {
            Ok(_) => return Ok(()),
            Err(e) => match e.is_timeout() {
                true => negatives.push(NegativeResult {
                    level: "info".to_string(),
                    description: format!("HTTPS request timeout for {domain}:{port} {e}"),
                }),
                false => negatives.push(NegativeResult {
                    level: "info".to_string(),
                    description: format!("HTTPS request failed for {domain}:{port} {e}"),
                }),
            },
        }
    }
    Err(negatives)
}
