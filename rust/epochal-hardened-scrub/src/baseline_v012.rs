//! Faithful reproduction of `epochal-org/epochal` v0.1.2 `cli/src/session/scrub.rs`
//! (commit `feb75f1`) for apples-to-apples differential fuzzing against [`crate::HardenedScrubber`].

use std::mem;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};

const KEPT_HEADERS: [&str; 1] = ["content-type"];

static CREATED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""(created|created_at)"(\s*):(\s*)\d+"#).expect("valid regex"));

/// A body end that a later chunk could complete into a [`CREATED`] match.
static UNFINISHED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#""(?:c(?:r(?:e(?:a(?:t(?:e(?:d(?:_(?:at?)?)?)?)?)?)?)?)?)?$|"created(?:_at)?"\s*(?::\s*\d*)?$"#,
    )
    .expect("valid regex")
});

/// Epochal v0.1.2 response header filter: keeps only `content-type`.
pub fn headers<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<(String, String)> {
    headers
        .filter(|(name, _)| KEPT_HEADERS.iter().any(|k| k.eq_ignore_ascii_case(name)))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect()
}

/// Epochal v0.1.2 streaming body scrubber.
pub struct Scrub {
    as_of: String,
    pending: Vec<u8>,
}

impl Scrub {
    /// Creates a baseline v0.1.2 scrubber pinned to `as_of_epoch`.
    pub fn new(as_of_epoch: i64) -> Self {
        Self {
            as_of: as_of_epoch.to_string(),
            pending: Vec::new(),
        }
    }

    /// Pushes a stream chunk and returns the scrubbed bytes ready to emit.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        let hold = UNFINISHED
            .find(&self.pending)
            .map_or(self.pending.len(), |m| m.start());
        let rest = self.pending.split_off(hold);
        let done = mem::replace(&mut self.pending, rest);
        self.rewrite(&done)
    }

    /// Flushes any held tail bytes on stream EOF.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = mem::take(&mut self.pending);
        self.rewrite(&rest)
    }

    /// Returns the number of currently buffered tail bytes (useful for OOM DoS checks).
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn rewrite(&self, data: &[u8]) -> Vec<u8> {
        CREATED
            .replace_all(data, |c: &Captures| {
                let mut out = Vec::new();
                out.push(b'"');
                out.extend_from_slice(&c[1]);
                out.push(b'"');
                out.extend_from_slice(&c[2]);
                out.push(b':');
                out.extend_from_slice(&c[3]);
                out.extend_from_slice(self.as_of.as_bytes());
                out
            })
            .into_owned()
    }
}
