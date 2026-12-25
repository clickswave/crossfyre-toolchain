//! What a command makes of the lines its daemon streams, up to how the run ended.

use tokio::io::{AsyncBufRead, Lines};

/// Why a command fails whose daemon went away part way, as one that crashed or was
/// restarted does.
pub const BROKEN_OFF: &str = "the daemon closed the connection before it was done";

/// Give `each` the lines of a run as the daemon streams them, to the last one, and say
/// whether the run is done, or ended in an error ([`crate::is_error`]), which that line
/// says. A stream that ends with neither is an error of its own, [`BROKEN_OFF`]: what came
/// is not all there was.
pub async fn follow<R: AsyncBufRead + Unpin>(
    lines: &mut Lines<R>,
    mut each: impl FnMut(&str),
) -> std::io::Result<bool> {
    while let Some(line) = lines.next_line().await? {
        each(&line);
        if crate::is_error(&line) {
            return Ok(false);
        }
        if serde_json::from_str::<serde_json::Value>(&line).is_ok_and(|v| v["type"] == "done") {
            return Ok(true);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        BROKEN_OFF,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    /// A run is followed to its `done` or its error and no further, and one that ends with
    /// neither has broken off.
    #[tokio::test]
    async fn a_run_is_done_failed_or_broken_off() {
        for (said, seen, ended) in [
            (
                "{\"type\":\"ack\"}\n{\"type\":\"done\"}\n{\"type\":\"log\"}\n",
                2,
                Ok(true),
            ),
            ("{\"type\":\"error\"}\n{\"type\":\"done\"}\n", 1, Ok(false)),
            (
                "{\"type\":\"ack\"}\n{\"type\":\"result\",\"status\":\"error\"}\n",
                2,
                Err(BROKEN_OFF.to_string()),
            ),
            ("", 0, Err(BROKEN_OFF.to_string())),
        ] {
            let mut n = 0;
            let got = follow(&mut said.as_bytes().lines(), |_| n += 1).await;
            assert_eq!((n, got.map_err(|e| e.to_string())), (seen, ended), "{said}");
        }
    }
}
