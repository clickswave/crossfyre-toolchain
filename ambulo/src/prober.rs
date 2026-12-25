use crate::libs::cli_args;
use crate::store::Work;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue};
use transport::Client;

#[derive(Debug)]
pub struct Prober {
    config: cli_args::Args,
    client: Client,
    /// Wildcard/soft-404 baseline learned at calibration time. When a target answers
    /// "success" for paths that cannot exist (an SPA serving index.html for everything,
    /// a catch-all 200 error page), every wordlist entry would otherwise be a false
    /// "found". If set, a probe whose status + body size match this baseline is demoted
    /// to not_found. `None` = the target 404s honestly, so no suppression happens.
    soft404: Option<Soft404>,
}

#[derive(Debug, Clone)]
struct Soft404 {
    status: u16,
    len_lo: i64,
    len_hi: i64,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Option<Vec<String>>,
    pub headers_length: i64,
    pub body_length: i64,
    /// Where the request actually landed. Equal to the requested URL for a direct
    /// hit; when redirects were followed it is the final destination, so the node
    /// can show "requested -> final" instead of a bare redirect finding.
    pub final_url: String,
}

#[derive(Debug)]
pub struct ProbeResult {
    pub status: String,
    pub response: Response,
}

#[derive(Debug)]
pub enum ProbeError {
    UnsupportedMethod(String),
    RequestFailed(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::UnsupportedMethod(method) => {
                write!(f, "Unsupported HTTP method: {method}")
            }
            ProbeError::RequestFailed(err) => write!(f, "Request failed: {err}"),
        }
    }
}

impl Prober {
    pub async fn new(config: &cli_args::Args) -> Result<Self, String> {
        let policy = if config.follow_redirects {
            if config.follow_redirects_depth == 0 {
                transport::Redirect::Limited(usize::MAX) // effectively unlimited
            } else {
                transport::Redirect::Limited(config.follow_redirects_depth as usize)
            }
        } else {
            transport::Redirect::None
        };

        let user_agent = if config.random_user_agent_scan {
            crate::libs::rng::user_agent(None)
        } else {
            config.user_agent.clone()
        };

        let mut headers_map = HeaderMap::new();

        for header in &config.headers {
            if let Some((key, value)) = header.split_once(':') {
                let header_name = HeaderName::from_bytes(key.trim().as_bytes())
                    .map_err(|e| format!("Invalid header name '{key}': {e}"))?;
                let header_value = HeaderValue::from_str(value.trim())
                    // Without the value, which can be a credential's: this reaches whoever
                    // reads the scan.
                    .map_err(|e| format!("Invalid value for header '{key}': {e}"))?;
                headers_map.insert(header_name, header_value);
            } else {
                return Err(format!(
                    "Invalid header format '{header}'. Use 'Key: Value'"
                ));
            }
        }

        // --- Build Cookie header from config.cookies ---
        if !config.cookies.is_empty() {
            let cookie_string = config
                .cookies
                .iter()
                .filter_map(|c| c.split_once(':'))
                .map(|(k, v)| format!("{}={}", k.trim(), v.trim()))
                .collect::<Vec<_>>()
                .join("; ");

            headers_map.insert(
                COOKIE,
                HeaderValue::from_str(&cookie_string)
                    .map_err(|e| format!("Invalid cookie header: {e}"))?,
            );
        }

        // --- Add Basic Auth if configured ---
        if !config.basic_auth.is_empty() {
            if let Some((username, password)) = config.basic_auth.split_once(':') {
                let credentials = format!("{username}:{password}"); // password may be empty
                let encoded = STANDARD.encode(credentials);
                let value = format!("Basic {encoded}");
                headers_map.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&value)
                        .map_err(|e| format!("Invalid basic auth header: {e}"))?,
                );
            } else {
                return Err(format!(
                    "Invalid basic_auth format '{}'. Use 'username:password'",
                    config.basic_auth
                ));
            }
        }

        // Content-discovery client via the transport layer. Config headers/cookies
        // are app headers (always sent); the impersonate backend emulates a real
        // browser fingerprint from the UA family. accept_invalid_certs stays false as
        // before. The timeout covers the body too: a target that takes a request and
        // never finishes answering would otherwise keep a worker, and its place under a
        // rate cap, for ever.
        // Attribution token (Identify posture) survives emulation as an app header.
        if let Some(token) = &config.identify {
            if let Ok(val) = transport::HeaderValue::from_str(token) {
                headers_map.insert(transport::HeaderName::from_static("x-bug-bounty"), val);
            }
        }
        let reqwest_client = transport::build_client(
            transport::ClientConfig {
                timeout: Some(std::time::Duration::from_millis(config.timeout.max(1000))),
                redirect: policy,
                accept_invalid_certs: false,
                cookie_store: config.store_cookies,
                user_agent: Some(user_agent),
                browser_headers: transport::HeaderMap::new(),
                extra_headers: headers_map,
                emulate: config.evasive,
                resolve: config.resolve.clone(),
                block_internal: config.block_internal,
                block_metadata: false,
                keep_out: None,
                // A redirect off the target's origin is reported as the 3xx it is,
                // not followed to a host the run was not pointed at.
                same_origin_redirects: true,
            },
            &config.egress,
        )
        .map_err(|e| format!("Failed to create HTTP client: {e}"))?;

        Ok(Self {
            config: config.clone(),
            client: reqwest_client,
            soft404: None,
        })
    }

    /// Probe a few paths that almost certainly do not exist. If the target answers with a
    /// "success" status and a stable body size for them, it wildcards (soft-404s), and we record
    /// that baseline so real probes matching it are not reported as findings. Only engages when at
    /// least two synthetic probes agree on the same success status with a tight body-length spread,
    /// so an honest 404 target (or one with genuinely varied pages) is left untouched.
    pub async fn calibrate(&mut self) {
        let bases = self.config.url.clone();
        let Some(base) = bases.first() else { return };
        let synthetic = [
            "cfx404probe-zqx1w9",
            "this-path-should-not-exist-8f3a2b",
            "wildcard-calibration-5m7k",
        ];
        let mut hits: Vec<(u16, i64)> = Vec::new();
        for p in synthetic {
            let work = Work {
                url: calibration_url(base, &self.config.fuzz_marker, p),
                entry_id: -1,
                method: "get".to_string(),
            };
            if let Ok(res) = self.probe_url(&work, false).await {
                if res.status == "found" {
                    hits.push((res.response.status, res.response.body_length));
                }
            }
        }
        // Need >=2 agreeing on the same success status.
        if hits.len() < 2 {
            return;
        }
        let status = hits[0].0;
        if !hits.iter().all(|(s, _)| *s == status) {
            return;
        }
        let lens: Vec<i64> = hits.iter().map(|(_, l)| *l).collect();
        let lo = *lens.iter().min().unwrap();
        let hi = *lens.iter().max().unwrap();
        // Require a tight spread; a widely varying "not found" page is not a reliable oracle and we
        // would rather report a few extra hits than silently swallow real endpoints of varied size.
        if hi - lo > 512 {
            return;
        }
        // Small margin absorbs the length difference from the reflected path itself.
        let margin = 128;
        self.soft404 = Some(Soft404 {
            status,
            len_lo: lo - margin,
            len_hi: hi + margin,
        });
        eprintln!(
            "[ambulo] soft-404 wildcard detected (status={status}, body ~{lo}-{hi}B); suppressing matching probes"
        );
    }

    pub async fn probe_url(
        &self,
        work: &Work,
        random_agent: bool,
    ) -> Result<ProbeResult, ProbeError> {
        let url = &work.url;
        let method = &work.method;

        // Build the request
        let mut request_builder = match method.as_str() {
            "get" => self.client.get(url),
            "post" => self.client.post(url),
            "put" => self.client.put(url),
            "delete" => self.client.delete(url),
            "head" => self.client.head(url),
            other => {
                return Err(ProbeError::UnsupportedMethod(format!(
                    "Unsupported HTTP method: {other}"
                )));
            }
        };

        if random_agent {
            // If random_user_agent_scan is true, set a random user agent
            let user_agent = crate::libs::rng::user_agent(None);
            request_builder = request_builder.header(reqwest::header::USER_AGENT, user_agent)
        }

        // Send the request, within the scan's rate cap when it has one.
        let cap = transport::limit::admit_url(url).await;
        let response = transport::limit::carry(request_builder, &cap).send().await;

        let valid_response = match response {
            Ok(resp) => resp,
            Err(e) => {
                return Err(ProbeError::RequestFailed(format!(
                    "Failed to send request: {e}"
                )));
            }
        };

        let response_status = valid_response.status().as_u16();
        // The URL the response came from. With redirects followed this is the
        // final hop; captured before the body is consumed below.
        let final_url = valid_response.url().to_string();

        let mut probe_status = match &self.config.success_status_codes.contains(&response_status) {
            true => "found",
            false => "not_found",
        }
        .to_string();

        // headers format --> Name: Value
        // Read for Retry-After on a 429, and counted for the result; never kept.
        let headers = valid_response
            .headers()
            .iter()
            .map(|(name, value)| format!("{}: {}", name.as_str(), value.to_str().unwrap_or("")))
            .collect::<Vec<String>>();
        let headers_length = headers.len() as i64;
        let headers = Some(headers);
        // The body is not kept, only its length: the declared one when there is one, so
        // the body need not be read for it.
        let body_length = match valid_response.content_length() {
            Some(len) => len as i64,
            None => body_length(valid_response).await,
        };

        // Demote a "found" that matches the learned soft-404 wildcard (same success status and a
        // body size inside the calibrated band): the target answers this way for absent paths too,
        // so it is not a real discovery.
        if probe_status == "found" {
            if let Some(s) = &self.soft404 {
                if response_status == s.status && body_length >= s.len_lo && body_length <= s.len_hi
                {
                    probe_status = "not_found".to_string();
                }
            }
        }

        // Create and return the ProbeResult
        Ok(ProbeResult {
            status: probe_status,
            response: Response {
                status: response_status,
                headers,
                headers_length,
                body_length,
                final_url,
            },
        })
    }
}

/// The URL a calibration probe requests: the synthetic word where a wordlist entry
/// would go, so the baseline describes the page a real miss gets. A URL with no
/// marker is probed beneath it.
/// How long a body with no declared length is, counted as it arrives and not
/// kept. Counting stops at [`crate::crawler::MAX_BODY_BYTES`]: past that, a
/// soft-404 band has long stopped telling pages apart, and the body is the
/// target's to make endless. 0 when the body fails part way, as it always was.
async fn body_length(mut resp: transport::Response) -> i64 {
    let mut seen = 0usize;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                seen += chunk.len();
                if seen >= crate::crawler::MAX_BODY_BYTES {
                    return crate::crawler::MAX_BODY_BYTES as i64;
                }
            }
            Ok(None) => return seen as i64,
            Err(_) => return 0,
        }
    }
}

fn calibration_url(base: &str, marker: &str, word: &str) -> String {
    if base.contains(marker) {
        base.replace(marker, word)
    } else {
        format!("{}/{word}", base.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_calibration_probe_takes_the_place_of_the_marker() {
        // Appended after the marker, the probe asked for `/::FUZZ::/probe`, a
        // path no wordlist entry ever produces, so the baseline described the
        // wrong page.
        assert_eq!(
            calibration_url("http://h/::FUZZ::", "::FUZZ::", "probe"),
            "http://h/probe"
        );
        assert_eq!(
            calibration_url("http://h/api/::FUZZ::.json", "::FUZZ::", "probe"),
            "http://h/api/probe.json"
        );
    }

    #[test]
    fn a_url_without_a_marker_is_probed_beneath_it() {
        assert_eq!(
            calibration_url("http://h/app/", "::FUZZ::", "probe"),
            "http://h/app/probe"
        );
    }

    /// A target that takes every request, writes `said` and then keeps the connection
    /// open without another byte.
    async fn stalls_after(said: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(said.as_bytes()).await;
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        base
    }

    /// What a probe of a target that [`stalls_after`] `said` gives, with a timeout of a
    /// second, or a panic when it is still waiting after five.
    async fn probed(said: &'static str) -> Result<ProbeResult, ProbeError> {
        let base = stalls_after(said).await;
        let mut args = cli_args::defaults_for_tests();
        args.url = vec![format!("{base}/::FUZZ::")];
        args.timeout = 1000;
        let prober = Prober::new(&args).await.unwrap();
        let work = Work {
            url: format!("{base}/admin"),
            entry_id: 1,
            method: "get".into(),
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            prober.probe_url(&work, false),
        )
        .await
        .expect("the probe waits on a target that never finishes answering")
    }

    #[tokio::test]
    async fn a_target_that_never_answers_is_a_failed_request() {
        let got = probed("").await;
        assert!(matches!(got, Err(ProbeError::RequestFailed(_))), "{got:?}");
    }

    /// The path answered, so it is found, whatever became of its body.
    #[tokio::test]
    async fn a_body_that_never_ends_does_not_hold_the_probe() {
        let got = probed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n")
            .await
            .unwrap();
        assert_eq!((got.status.as_str(), got.response.status), ("found", 200));
    }

    #[tokio::test]
    async fn a_followed_redirect_stays_on_the_target() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        fn listen(reply: String) -> (u16, std::sync::Arc<AtomicUsize>) {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let seen = std::sync::Arc::new(AtomicUsize::new(0));
            let count = std::sync::Arc::clone(&seen);
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(mut s) = s else { return };
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).unwrap_or(0) > 0 {
                        count.fetch_add(1, Ordering::SeqCst);
                        let _ = s.write_all(reply.as_bytes());
                    }
                }
            });
            (port, seen)
        }
        let (inner, inner_seen) =
            listen("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into());
        let (outer, _) = listen(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{inner}/admin\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let mut args = cli_args::defaults_for_tests();
        args.url = vec![format!("http://127.0.0.1:{outer}/::FUZZ::")];
        args.follow_redirects = true;
        let prober = Prober::new(&args).await.unwrap();
        let work = Work {
            url: format!("http://127.0.0.1:{outer}/admin"),
            entry_id: 1,
            method: "get".into(),
        };
        let got = prober.probe_url(&work, false).await.unwrap();
        assert_eq!(got.response.status, 302);
        assert_eq!(
            inner_seen.load(Ordering::SeqCst),
            0,
            "a host the run was not pointed at was probed"
        );
    }
}
