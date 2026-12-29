use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use bytes::Bytes;
use cassia_core::{Body, Exchange, Headers, Message, Origin};
use http::{HeaderName, HeaderValue, Method, Version, header};
use rayon::prelude::*;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

/// Entries that are handled together.
const BATCH: usize = 512;
/// A batch also ends at this many bytes, so big entries do not pile up.
const BATCH_BYTES: usize = 8 << 20;

/// What was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Entries in the file.
    pub entries: u64,
    /// Entries that were not a usable request with its response.
    pub skipped: u64,
}

/// Reads an archive and hands over its exchanges in batches and in order.
/// Memory depends on the size of a batch, not on that of the file.
pub fn read(
    input: impl Read + Send,
    mut each: impl FnMut(Vec<Exchange>),
) -> Result<Summary, String> {
    let mut summary = Summary::default();
    let (send, receive) = sync_channel::<Vec<Box<RawValue>>>(1);
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let input = std::io::BufReader::with_capacity(1 << 20, input);
            let mut json = serde_json::Deserializer::from_reader(input);
            Seed(Level::File, &send)
                .deserialize(&mut json)
                .and_then(|found| json.end().map(|()| found))
        });
        for raw in receive {
            let first = summary.entries;
            let parsed: Vec<Option<Exchange>> = raw
                .par_iter()
                .enumerate()
                .map(|(i, raw)| exchange(raw.get(), first + i as u64))
                .collect();
            drop(raw);
            summary.entries += parsed.len() as u64;
            let batch: Vec<Exchange> = parsed.into_iter().flatten().collect();
            summary.skipped = summary
                .entries
                .min(summary.skipped + (summary.entries - first) - batch.len() as u64);
            each(batch);
        }
        match reader.join() {
            Ok(Ok(true)) => Ok(summary),
            Ok(Ok(false)) => Err("this is not a HAR file: `log.entries` is missing".to_string()),
            Ok(Err(e)) => Err(format!("this is not a valid HAR file: {e}")),
            Err(_) => Err("reading failed".to_string()),
        }
    })
}

#[derive(Clone, Copy)]
enum Level {
    File,
    Log,
    Entries,
}

/// Walks to `log.entries` and sends its members on; the result says whether
/// they were found.
struct Seed<'a>(Level, &'a SyncSender<Vec<Box<RawValue>>>);

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        match self.0 {
            Level::Entries => d.deserialize_seq(self),
            _ => d.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an HTTP archive")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let (wanted, next) = match self.0 {
            Level::File => ("log", Level::Log),
            _ => ("entries", Level::Entries),
        };
        let mut found = false;
        while let Some(key) = map.next_key::<Cow<'_, str>>()? {
            if key == wanted {
                found |= map.next_value_seed(Seed(next, self.1))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        let (mut batch, mut size) = (Vec::with_capacity(BATCH), 0);
        while let Some(entry) = seq.next_element::<Box<RawValue>>()? {
            size += entry.get().len();
            batch.push(entry);
            if batch.len() == BATCH || size >= BATCH_BYTES {
                size = 0;
                let full = std::mem::replace(&mut batch, Vec::with_capacity(BATCH));
                if self.1.send(full).is_err() {
                    break;
                }
            }
        }
        let _ = self.1.send(batch);
        Ok(true)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry<'a> {
    #[serde(borrow, default)]
    started_date_time: Cow<'a, str>,
    #[serde(default)]
    time: Option<f64>,
    #[serde(borrow)]
    request: Request<'a>,
    #[serde(borrow)]
    response: Response<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    #[serde(borrow)]
    method: Cow<'a, str>,
    #[serde(borrow)]
    url: Cow<'a, str>,
    #[serde(borrow, default)]
    http_version: Cow<'a, str>,
    #[serde(borrow, default)]
    headers: Vec<Field<'a>>,
    #[serde(borrow, default)]
    post_data: Option<PostData<'a>>,
    #[serde(default)]
    body_size: Option<i64>,
}

#[derive(Deserialize)]
struct PostData<'a> {
    #[serde(borrow, default)]
    text: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    encoding: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response<'a> {
    status: i64,
    #[serde(borrow, default)]
    http_version: Cow<'a, str>,
    #[serde(borrow, default)]
    headers: Vec<Field<'a>>,
    #[serde(borrow, default)]
    content: Option<Content<'a>>,
}

#[derive(Deserialize)]
struct Content<'a> {
    #[serde(default)]
    size: Option<i64>,
    #[serde(borrow, default)]
    text: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    encoding: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Field<'a> {
    #[serde(borrow)]
    name: Cow<'a, str>,
    #[serde(borrow, default)]
    value: Cow<'a, str>,
}

fn exchange(raw: &str, position: u64) -> Option<Exchange> {
    let e: Entry<'_> = serde_json::from_str(raw).ok()?;
    let method: Method = e.request.method.parse().ok()?;
    let status = u16::try_from(e.response.status).ok()?;
    let url = e.request.url.split('#').next().unwrap_or_default();
    let (secure, authority, target) = match url.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '?']).unwrap_or(rest.len());
            let secure = match scheme.to_ascii_lowercase().as_str() {
                "https" | "wss" => Some(true),
                "http" | "ws" => Some(false),
                // Extensions, data URLs and the like are not HTTP.
                _ => return None,
            };
            let target = match &rest[end..] {
                "" => "/".to_string(),
                // Recorders write `OPTIONS *` like this.
                "/*" if method == Method::OPTIONS => "*".to_string(),
                query if query.starts_with('?') => format!("/{query}"),
                path => path.to_string(),
            };
            (secure, Some(rest[..end].to_string()), target)
        }
        None if url.starts_with("data:") => return None,
        None => (None, None, url.to_string()),
    };
    let mut x = Exchange::new(Origin::Recorded, method, target, status);
    (x.secure, x.authority, x.position) = (secure, authority, Some(position));
    x.request_version = version(&e.request.http_version);
    x.response_version = version(&e.response.http_version);
    x.received = parse_time(&e.started_date_time).map(|t| {
        let took = e
            .time
            .filter(|t| t.is_finite() && (0.0..1e9).contains(t))
            .unwrap_or(0.0);
        t + Duration::from_secs_f64(took / 1000.0)
    });

    let request = headers(e.request.headers);
    let body = match e
        .request
        .post_data
        .and_then(|p| Some((p.text?, p.encoding)))
    {
        Some((text, encoding)) if !text.is_empty() => {
            let bytes = decode(text, encoding.as_deref())?;
            Body::from_bytes(bytes)
        }
        _ => size_only(e.request.body_size),
    };
    x.request = Message {
        headers: request,
        body,
        ..Default::default()
    };

    let response = headers(e.response.headers);
    let body = match e.response.content {
        None => Body::Unknown,
        Some(c) => match c.text.filter(|t| !t.is_empty()) {
            Some(text) => {
                let bytes = decode(text, c.encoding.as_deref())?;
                let len = c
                    .size
                    .and_then(|s| u64::try_from(s).ok())
                    .unwrap_or(bytes.len() as u64);
                Body::Some {
                    len: Some(len),
                    bytes: Some(bytes),
                }
            }
            None => size_only(c.size),
        },
    };
    x.response = Message {
        headers: response,
        body,
        ..Default::default()
    };
    Some(x)
}

fn size_only(size: Option<i64>) -> Body {
    match size.map(u64::try_from) {
        Some(Ok(0)) => Body::Empty,
        Some(Ok(n)) => Body::Some {
            len: Some(n),
            bytes: None,
        },
        _ => Body::Unknown,
    }
}

fn decode(text: Cow<'_, str>, encoding: Option<&str>) -> Option<Bytes> {
    match encoding {
        Some("base64") => BASE64_STANDARD
            .decode(text.as_bytes())
            .ok()
            .map(Bytes::from),
        _ => Some(Bytes::from(text.into_owned())),
    }
}

fn headers(fields: Vec<Field<'_>>) -> Headers {
    let mut out = Headers::new();
    for field in fields {
        // HTTP/2 pseudo fields such as `:path` repeat the first line.
        let Ok(name) = HeaderName::try_from(field.name.as_ref()) else {
            continue;
        };
        // Browsers join repeated fields with line feeds.
        let lines: Vec<&str> = match name == header::SET_COOKIE || field.value.contains('\n') {
            true => field.value.split('\n').collect(),
            false => vec![&field.value],
        };
        for line in lines {
            if let Ok(value) = HeaderValue::from_bytes(line.trim_end_matches('\r').as_bytes()) {
                out.push(name.clone(), value);
            }
        }
    }
    out
}

fn version(text: &str) -> Option<Version> {
    match text.to_ascii_lowercase().as_str() {
        "http/1.0" => Some(Version::HTTP_10),
        "http/1.1" => Some(Version::HTTP_11),
        "http/2" | "http/2.0" | "h2" | "h2c" => Some(Version::HTTP_2),
        "http/3" | "http/3.0" | "h3" => Some(Version::HTTP_3),
        _ => None,
    }
}

/// Parses `2026-12-29T10:00:00.123+01:00`.
fn parse_time(text: &str) -> Option<SystemTime> {
    let (date, time) = text.split_once(['T', 't'])?;
    let mut date = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let at = time.find(['Z', 'z', '+', '-']).unwrap_or(time.len());
    let (clock, zone) = time.split_at(at);
    let mut clock = clock.splitn(3, ':');
    let (hour, minute) = (
        clock.next()?.parse::<i64>().ok()?,
        clock.next()?.parse::<i64>().ok()?,
    );
    let second: f64 = clock.next()?.parse().ok()?;
    let offset = match zone
        .strip_prefix('+')
        .map(|z| (1, z))
        .or(zone.strip_prefix('-').map(|z| (-1, z)))
    {
        Some((sign, z)) => {
            let (h, m) = z
                .split_once(':')
                .unwrap_or((z.get(..2)?, z.get(2..).unwrap_or("0")));
            sign * (h.parse::<i64>().ok()? * 3600 + m.parse::<i64>().unwrap_or(0) * 60)
        }
        None => 0,
    };
    if !(1..=12).contains(&month)
        || !(1970..10_000).contains(&year)
        || !(0.0..61.0).contains(&second)
    {
        return None;
    }
    // Days since 1970, counting years from March.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 - offset;
    Some(
        UNIX_EPOCH
            + Duration::from_secs(u64::try_from(seconds).ok()?)
            + Duration::from_secs_f64(second),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Result<(Vec<Exchange>, Summary), String> {
        let mut out = Vec::new();
        let summary = read(text.as_bytes(), |b| out.extend(b))?;
        Ok((out, summary))
    }

    #[test]
    fn reads_entries() {
        let har = r#"{"log": {"version": "1.2", "pages": [{"entries": 1}], "entries": [
          {"startedDateTime": "2026-12-29T10:00:00.5+01:00", "time": 500,
           "request": {"method": "POST", "url": "https://a.test/x?q=1#f", "httpVersion": "h2",
             "headers": [{"name": ":path", "value": "/x"}, {"name": "Content-Type", "value": "a\/b"}],
             "postData": {"mimeType": "a/b", "text": "hi"}, "bodySize": 2},
           "response": {"status": 200, "httpVersion": "HTTP/2.0",
             "headers": [{"name": "Set-Cookie", "value": "a=1\nb=2"}],
             "content": {"size": 3, "text": "YWJj", "encoding": "base64"}}},
          {"request": {"method": "GET", "url": "chrome-extension://x/y"}, "response": {"status": 200}},
          {"request": 5}
        ]}}"#;
        let (xs, summary) = all(har).unwrap();
        assert_eq!(
            summary,
            Summary {
                entries: 3,
                skipped: 2
            }
        );
        let x = &xs[0];
        assert_eq!((x.target.as_str(), x.secure), ("/x?q=1", Some(true)));
        assert_eq!(x.request.headers.len(), 1);
        assert_eq!(x.response.headers.count(&header::SET_COOKIE), 2);
        assert_eq!(x.response.body.bytes().unwrap(), "abc");
        let date = httpdate::fmt_http_date(x.received.unwrap());
        assert_eq!(date, "Tue, 29 Dec 2026 09:00:01 GMT");
    }

    #[test]
    fn explains_bad_files() {
        assert!(all("{}").unwrap_err().contains("entries"));
        assert!(all("[1]").unwrap_err().contains("valid"));
        assert!(all("{\"log\": {\"entries\": [").is_err());
    }

    #[test]
    fn keeps_order_across_batches() {
        let entry = |i: usize| {
            format!(
                r#"{{"request":{{"method":"GET","url":"http://a/{i}"}},"response":{{"status":200}}}}"#
            )
        };
        let entries: Vec<String> = (0..2000).map(entry).collect();
        let (xs, _) = all(&format!(
            r#"{{"log":{{"entries":[{}]}}}}"#,
            entries.join(",")
        ))
        .unwrap();
        assert!(
            xs.iter()
                .enumerate()
                .all(|(i, x)| x.target == format!("/{i}") && x.position == Some(i as u64))
        );
    }
}
