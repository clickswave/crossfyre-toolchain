//! The passive sources, each asked for the names it knows under a domain. One that did not
//! answer with names gives why, as no names from it says nothing of the domain.

pub(crate) mod alienvault;
pub(crate) mod anubisdb;
pub(crate) mod certspotter;
pub(crate) mod crt_sh;
pub(crate) mod hackertarget;
pub(crate) mod subdomain_center;
pub(crate) mod urlscan;

/// The body of a source's answer to `request`, or why there is none. An answer that is not
/// a success, such as a rate limit's, is none.
pub(crate) async fn ask(request: transport::RequestBuilder) -> Result<String, String> {
    let response = request.send().await.map_err(|e| {
        if e.is_timeout() {
            "it did not answer in time"
        } else {
            "it could not be reached"
        }
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("it answered {}", status.as_u16()));
    }
    response
        .text()
        .await
        .map_err(|_| "its answer broke off".to_string())
}

/// Why an answer that is not what the source's API gives has no names.
pub(crate) fn unread(e: serde_json::Error) -> String {
    format!("its answer does not read: {}", quoted(&e.to_string()))
}

/// As much of `said`, which holds a source's own words, as a reason quotes.
fn quoted(said: &str) -> String {
    said.chars().take(100).collect()
}

#[cfg(test)]
mod tests {
    use super::{ask, unread};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A listener that gives every connection `answer` and closes it, and its URL.
    async fn answering(answer: &'static str) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = l.accept().await {
                let mut asked = [0u8; 4096];
                let _ = stream.read(&mut asked).await;
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        url
    }

    /// The error of an answer that is one long text holds all of it.
    #[test]
    fn a_reason_does_not_hold_a_whole_answer() {
        let body = format!("\"{}\"", "x".repeat(5000));
        let e = serde_json::from_str::<Vec<String>>(&body).unwrap_err();
        let why = unread(e);
        assert!(
            why.starts_with("its answer does not read: invalid type"),
            "{why}"
        );
        assert!(why.len() < 150, "{} long", why.len());
    }

    #[tokio::test]
    async fn an_answer_that_is_no_success_or_never_came_is_a_failure_with_its_reason() {
        let client = transport::build_client(
            transport::ClientConfig::default(),
            &transport::Egress::Direct,
        )
        .unwrap();
        for (answer, expected) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]",
                Ok("[]".to_string()),
            ),
            (
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\n\r\n[]",
                Err("it answered 502".to_string()),
            ),
            (
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
                Err("it answered 429".to_string()),
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n[",
                Err("its answer broke off".to_string()),
            ),
            ("", Err("it could not be reached".to_string())),
        ] {
            let url = answering(answer).await;
            assert_eq!(ask(client.get(&url)).await, expected, "{answer:?}");
        }
    }
}
