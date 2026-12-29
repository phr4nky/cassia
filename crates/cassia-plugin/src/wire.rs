//! How batches and findings are laid out in memory.
//!
//! All integers are little-endian. A `text` is its length as `u32` and then
//! its bytes. Fields that may be missing start with a byte: 0 if missing.
//!
//! ```text
//! batch    = "CSB1" u32:count rule* u32:count exchange*     rule = u32
//! exchange = u8:origin (0 described, 1 live, 2 in process, 3 recorded)
//!            u8:secure (0 unknown, 1 no, 2 yes)
//!            u8:request-version u8:response-version (0 unknown, 10, 11, 20, 30)
//!            u16:status text:method text:target
//!            [text]:authority [text]:route i64:received (Unix seconds or -1)
//!            message message
//! message  = fields u8:content (0 unknown, 1 none, 2 some) fields:trailers
//!            after 2: i64:length (or -1) [text]:bytes
//! fields   = u32:count (text:name [text]:value)*
//! result   = "CSF1" u32:count u32:applied* u32:count finding*
//!            how often each rule applied, in the order of the batch
//! finding  = u32:rule u32:exchange text:message
//! ```
//!
//! Reading checks every length, since the other side is not trusted.

use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use cassia_core::rule::{BatchFinding, BatchResult};
use cassia_core::{Body, Exchange, Headers, Message, Origin};
use http::{HeaderName, HeaderValue, Method, Version};

const BATCH: &[u8] = b"CSB1";
const RESULT: &[u8] = b"CSF1";
/// Longer messages are cut.
const MAX_MESSAGE: usize = 2000;

struct Out(Vec<u8>);

impl Out {
    fn u8(&mut self, n: u8) {
        self.0.push(n);
    }
    fn u32(&mut self, n: usize) {
        self.0.extend_from_slice(&(n as u32).to_le_bytes());
    }
    fn i64(&mut self, n: i64) {
        self.0.extend_from_slice(&n.to_le_bytes());
    }
    fn text(&mut self, bytes: &[u8]) {
        self.u32(bytes.len());
        self.0.extend_from_slice(bytes);
    }
    fn maybe(&mut self, bytes: Option<&[u8]>) {
        self.u8(bytes.is_some().into());
        if let Some(bytes) = bytes {
            self.text(bytes);
        }
    }
    fn fields(&mut self, headers: &Headers) {
        self.u32(headers.len());
        for h in headers {
            self.text(h.name.as_str().as_bytes());
            self.maybe(h.value.as_ref().map(HeaderValue::as_bytes));
        }
    }
    fn message(&mut self, m: &Message) {
        self.fields(&m.headers);
        match &m.body {
            Body::Unknown => self.u8(0),
            Body::Empty => self.u8(1),
            Body::Some { len, bytes } => {
                self.u8(2);
                self.i64(len.and_then(|n| i64::try_from(n).ok()).unwrap_or(-1));
                self.maybe(bytes.as_deref());
            }
        }
        self.fields(&m.trailers);
    }
}

/// Lays out a batch with the numbers of the rules to run.
pub fn encode_batch(active: &[u32], exchanges: &[Exchange]) -> Vec<u8> {
    let mut out = Out(BATCH.to_vec());
    out.u32(active.len());
    active.iter().for_each(|r| out.u32(*r as usize));
    out.u32(exchanges.len());
    for x in exchanges {
        out.u8(match x.origin {
            Origin::Described => 0,
            Origin::Live => 1,
            Origin::InProcess => 2,
            Origin::Recorded => 3,
        });
        out.u8(match x.secure {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });
        out.u8(version_number(x.request_version));
        out.u8(version_number(x.response_version));
        out.0.extend_from_slice(&x.status.to_le_bytes());
        out.text(x.method.as_str().as_bytes());
        out.text(x.target.as_bytes());
        out.maybe(x.authority.as_ref().map(String::as_bytes));
        out.maybe(x.route.as_ref().map(|r| r.as_bytes()));
        let since = x.received.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        out.i64(since.map_or(-1, |d| d.as_secs() as i64));
        out.message(&x.request);
        out.message(&x.response);
    }
    out.0
}

/// Lays out a result.
pub fn encode_result(result: &BatchResult) -> Vec<u8> {
    let mut out = Out(RESULT.to_vec());
    out.u32(result.applied.len());
    result.applied.iter().for_each(|n| out.u32(*n as usize));
    out.u32(result.findings.len());
    for f in &result.findings {
        out.u32(f.rule as usize);
        out.u32(f.exchange as usize);
        out.text(f.message.as_bytes());
    }
    out.0
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (now, later) = self.0.split_at_checked(n)?;
        self.0 = later;
        Some(now)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn text(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.text()?.to_vec()).ok()
    }
    fn maybe(&mut self) -> Option<Option<&'a [u8]>> {
        match self.u8()? {
            0 => Some(None),
            _ => self.text().map(Some),
        }
    }
    fn maybe_string(&mut self) -> Option<Option<String>> {
        match self.maybe()? {
            None => Some(None),
            Some(text) => String::from_utf8(text.to_vec()).ok().map(Some),
        }
    }
    fn fields(&mut self) -> Option<Headers> {
        let mut out = Headers::new();
        for _ in 0..self.u32()? {
            let name = HeaderName::from_bytes(self.text()?).ok()?;
            match self.maybe()? {
                Some(value) => out.push(name, HeaderValue::from_bytes(value).ok()?),
                None => out.declare(name),
            }
        }
        Some(out)
    }
    fn message(&mut self) -> Option<Message> {
        let headers = self.fields()?;
        let body = match self.u8()? {
            0 => Body::Unknown,
            1 => Body::Empty,
            _ => {
                let len = u64::try_from(self.i64()?).ok();
                let bytes = self.maybe()?.map(Bytes::copy_from_slice);
                Body::Some { len, bytes }
            }
        };
        let trailers = self.fields()?;
        Some(Message {
            headers,
            body,
            trailers,
        })
    }
}

/// Reads a batch; `None` if it is not valid.
pub fn decode_batch(bytes: &[u8]) -> Option<(Vec<u32>, Vec<Exchange>)> {
    let mut input = In(bytes.strip_prefix(BATCH)?);
    // Lists grow while reading, so a wrong count cannot reserve memory.
    let mut active = Vec::new();
    for _ in 0..input.u32()? {
        active.push(input.u32()?);
    }
    let mut all = Vec::new();
    for _ in 0..input.u32()? {
        let origin = match input.u8()? {
            0 => Origin::Described,
            1 => Origin::Live,
            2 => Origin::InProcess,
            _ => Origin::Recorded,
        };
        let secure = match input.u8()? {
            0 => None,
            n => Some(n == 2),
        };
        let versions = (version(input.u8()?), version(input.u8()?));
        let status = u16::from_le_bytes(input.take(2)?.try_into().ok()?);
        let method = Method::from_bytes(input.text()?).ok()?;
        let mut x = Exchange::new(origin, method, input.string()?, status);
        x.secure = secure;
        (x.request_version, x.response_version) = versions;
        x.authority = input.maybe_string()?;
        x.route = input.maybe_string()?.map(Into::into);
        let received = u64::try_from(input.i64()?).ok();
        x.received = received.and_then(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)));
        x.request = input.message()?;
        x.response = input.message()?;
        all.push(x);
    }
    Some((active, all))
}

/// Reads a result; `None` if it is not valid.
pub fn decode_result(bytes: &[u8]) -> Option<BatchResult> {
    let mut input = In(bytes.strip_prefix(RESULT)?);
    let mut applied = Vec::new();
    for _ in 0..input.u32()? {
        applied.push(input.u32()?);
    }
    let mut all = Vec::new();
    for _ in 0..input.u32()? {
        let (rule, exchange) = (input.u32()?, input.u32()?);
        let text = String::from_utf8_lossy(input.text()?);
        let message = text.chars().take(MAX_MESSAGE).collect();
        all.push(BatchFinding {
            rule,
            exchange,
            message,
        });
    }
    Some(BatchResult {
        applied,
        findings: all,
    })
}

fn version_number(v: Option<Version>) -> u8 {
    match v {
        Some(Version::HTTP_10) => 10,
        Some(Version::HTTP_11) => 11,
        Some(Version::HTTP_2) => 20,
        Some(Version::HTTP_3) => 30,
        _ => 0,
    }
}

fn version(n: u8) -> Option<Version> {
    match n {
        10 => Some(Version::HTTP_10),
        11 => Some(Version::HTTP_11),
        20 => Some(Version::HTTP_2),
        30 => Some(Version::HTTP_3),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cassia_core::example;

    fn batch() -> Vec<Exchange> {
        let text = "POST https://a.test/x?y HTTP/1.0 | A: 1 || hi => 200 @5 | B: 2 | ^C: 3 || \\xff && HEAD / => 204";
        let mut xs = example::parse(text, Origin::Recorded).unwrap();
        xs[0].route = Some("/x".into());
        xs[1].response.headers.declare(http::header::ETAG);
        xs.iter_mut().for_each(|x| x.position = None);
        xs
    }

    #[test]
    fn batches_survive() {
        let xs = batch();
        let (active, back) = decode_batch(&encode_batch(&[0, 7], &xs)).unwrap();
        assert_eq!(active, [0, 7]);
        assert_eq!(format!("{back:?}"), format!("{xs:?}"));
    }

    #[test]
    fn damaged_data_is_refused() {
        let good = encode_batch(&[1], &batch());
        for end in 0..good.len() {
            assert!(decode_batch(&good[..end]).is_none());
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = 0xff;
            let _ = decode_batch(&bad);
        }
        let mut huge = RESULT.to_vec();
        huge.extend([0xff; 4]);
        assert!(decode_result(&huge).is_none());
    }

    #[test]
    fn findings_survive() {
        let f = BatchFinding {
            rule: 1,
            exchange: 2,
            message: "ä".repeat(3000),
        };
        let back = decode_result(&encode_result(&BatchResult {
            applied: vec![4],
            findings: vec![f],
        }))
        .unwrap();
        assert_eq!(back.applied, [4]);
        let back = back.findings;
        assert_eq!(
            (
                back[0].rule,
                back[0].exchange,
                back[0].message.chars().count()
            ),
            (1, 2, 2000)
        );
    }
}
