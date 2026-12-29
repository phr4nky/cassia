use std::io::{self, Seek, SeekFrom, Write};
use std::time::{Duration, SystemTime};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use cassia_core::{Body, Exchange, Headers};
use http::Version;
use serde_json::{Value, json};

const END: &[u8] = b"\n]}}\n";

/// Writes an archive entry by entry. The file is complete after each one,
/// so an interrupted recording can still be read.
pub struct Writer<W> {
    out: W,
    first: bool,
}

impl<W: Write + Seek> Writer<W> {
    /// Starts an archive.
    pub fn new(mut out: W) -> io::Result<Self> {
        let creator = json!({ "name": "Cassia", "version": env!("CARGO_PKG_VERSION") });
        write!(
            out,
            r#"{{"log":{{"version":"1.2","creator":{creator},"entries":["#
        )?;
        out.write_all(END)?;
        out.flush()?;
        Ok(Self { out, first: true })
    }

    /// Adds an exchange. Remove credentials first with
    /// [`cassia_core::redact::exchange`].
    pub fn write(&mut self, x: &Exchange) -> io::Result<()> {
        self.out.seek(SeekFrom::End(-(END.len() as i64)))?;
        let mut text = if self.first { "\n" } else { ",\n" }.to_string();
        self.first = false;
        text.push_str(&entry(x).to_string());
        self.out.write_all(text.as_bytes())?;
        self.out.write_all(END)?;
        self.out.flush()
    }
}

/// An exchange as a HAR entry.
pub fn entry(x: &Exchange) -> Value {
    let scheme = if x.secure == Some(true) {
        "https"
    } else {
        "http"
    };
    let authority = x.authority.as_deref().unwrap_or("unknown.invalid");
    let url = match x.target.as_str() {
        t if t.starts_with('/') => format!("{scheme}://{authority}{t}"),
        "*" => format!("{scheme}://{authority}/*"),
        // The target of CONNECT is an authority.
        t => t.to_string(),
    };
    let mut request = json!({
        "method": x.method.as_str(),
        "url": url,
        "httpVersion": version(x.request_version),
        "cookies": [],
        "headers": headers(&x.request.headers),
        "queryString": [],
        "headersSize": -1,
        "bodySize": size(&x.request.body),
    });
    let media = |h: &Headers| {
        h.get(&http::header::CONTENT_TYPE)
            .unwrap_or_default()
            .to_string()
    };
    if let Some(bytes) = x.request.body.bytes() {
        let (text, encoding) = text(bytes);
        request["postData"] = json!({ "mimeType": media(&x.request.headers), "text": text });
        if let Some(encoding) = encoding {
            request["postData"]["encoding"] = json!(encoding);
        }
    }
    let mut content = json!({
        "size": size(&x.response.body),
        "mimeType": media(&x.response.headers),
    });
    if let Some(bytes) = x.response.body.bytes() {
        let (text, encoding) = text(bytes);
        content["text"] = json!(text);
        if let Some(encoding) = encoding {
            content["encoding"] = json!(encoding);
        }
    }
    json!({
        "startedDateTime": time(x.received.unwrap_or_else(SystemTime::now)),
        "time": 0,
        "request": request,
        "response": {
            "status": x.status,
            "statusText": "",
            "httpVersion": version(x.response_version),
            "cookies": [],
            "headers": headers(&x.response.headers),
            "content": content,
            "redirectURL": x.response.headers.get(&http::header::LOCATION).unwrap_or_default(),
            "headersSize": -1,
            "bodySize": size(&x.response.body),
        },
        "cache": {},
        "timings": { "send": 0, "wait": 0, "receive": 0 },
    })
}

fn headers(all: &Headers) -> Value {
    let one = |h: &cassia_core::Header| {
        let value = h
            .value
            .as_ref()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        json!({ "name": h.name.as_str(), "value": value.unwrap_or_default() })
    };
    all.iter().map(one).collect()
}

fn size(body: &Body) -> i64 {
    body.len().and_then(|n| i64::try_from(n).ok()).unwrap_or(-1)
}

fn text(bytes: &[u8]) -> (String, Option<&'static str>) {
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_string(), None),
        Err(_) => (BASE64_STANDARD.encode(bytes), Some("base64")),
    }
}

fn version(v: Option<Version>) -> &'static str {
    match v {
        Some(Version::HTTP_10) => "HTTP/1.0",
        Some(Version::HTTP_2) => "HTTP/2.0",
        Some(Version::HTTP_3) => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// `2026-12-29T10:00:00.123Z`
fn time(t: SystemTime) -> String {
    let since = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let days = (since.as_secs() / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let m = (5 * of_year + 2) / 153;
    let (day, month) = (
        of_year - (153 * m + 2) / 5 + 1,
        if m < 10 { m + 3 } else { m - 9 },
    );
    let year = year + era * 400 + i64::from(month <= 2);
    let s = since.as_secs() % 86_400;
    let (hour, minute, second, ms) = (s / 3600, s / 60 % 60, s % 60, since.subsec_millis());
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cassia_core::{Origin, example};

    #[test]
    fn what_is_written_can_be_read() {
        let text = "POST https://a.test/x?y | Content-Type: a/b || hi => 201 | Location: /1 | X-A: 1 | X-A: 2 || ok \
                    && GET / => 200 | Content-Type: image/png || \\xff\\xfe && OPTIONS * => 204";
        let mut written = example::parse(text, Origin::Recorded).unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(1_798_545_600_125);
        written.iter_mut().for_each(|x| x.received = Some(now));
        let mut file = io::Cursor::new(Vec::new());
        let mut writer = Writer::new(&mut file).unwrap();
        for x in &written {
            writer.write(x).unwrap();
        }
        let mut back = Vec::new();
        crate::read(file.get_ref().as_slice(), |b| back.extend(b)).unwrap();
        assert_eq!(format!("{back:?}"), format!("{written:?}"));
    }

    #[test]
    fn an_empty_archive_is_valid() {
        let mut file = io::Cursor::new(Vec::new());
        Writer::new(&mut file).unwrap();
        assert_eq!(
            crate::read(file.get_ref().as_slice(), |_| {})
                .unwrap()
                .entries,
            0
        );
    }
}
