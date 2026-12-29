//! Runs the program like a user does.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FLAWED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/flawed.yaml");
const SHOP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/shop/openapi.yaml"
);

fn cassia(folder: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cassia"))
        .args(args)
        .current_dir(folder)
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(out)))
}

fn found(report: &serde_json::Value) -> Vec<String> {
    let one = |f: &serde_json::Value| {
        format!(
            "{} {}",
            f["rule"].as_str().unwrap(),
            f["place"].as_str().unwrap()
        )
    };
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(one)
        .collect()
}

fn folder() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

/// Serves the shop until the test ends.
fn shop() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, shop::app()).await.unwrap();
        });
    });
    url
}

#[test]
fn a_flawed_description_has_exactly_these_findings() {
    let folder = folder();
    let out = cassia(folder.path(), &["lint", FLAWED, "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let expected = [
        "cookies/host-prefix GET /login → 200",
        "hsts/max-age GET /login → 200",
        "openapi/response-content GET /orders/{id} → 200",
        "rfc9110/content-not-allowed DELETE /orders/{id} → 204",
        "rfc9110/not-allowed-without-allow POST /orders → 405",
        "rfc9110/unauthorized-without-challenge GET /private → 401",
        "rfc9110/valid-etag GET /private → 200",
        "rfc9110/created-without-location POST /orders → 201",
    ];
    assert_eq!(found(&json(&out)), expected);
    assert!(!text(&out).contains("secret99"));
}

#[test]
fn the_settings_in_the_documentation_are_the_example() {
    let read = |p: &str| {
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(p)).unwrap()
    };
    assert!(read("docs/settings.md").contains(&read("examples/shop/cassia.toml")));
}

#[test]
fn formats_and_exit_codes() {
    let folder = folder();
    assert_eq!(
        cassia(folder.path(), &["lint", SHOP]).status.code(),
        Some(0)
    );
    assert_eq!(
        cassia(folder.path(), &["lint", FLAWED, "--fail-on", "never"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        cassia(folder.path(), &["lint", "missing.yaml"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(cassia(folder.path(), &["lint"]).status.code(), Some(2));

    let out = cassia(
        folder.path(),
        &["lint", FLAWED, "--format", "sarif", "--output", "out.sarif"],
    );
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    let sarif: serde_json::Value =
        serde_json::from_slice(&fs::read(folder.path().join("out.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 8);
}

#[test]
fn settings_change_rules() {
    let folder = folder();
    let config = |text: &str| fs::write(folder.path().join("cassia.toml"), text).unwrap();
    fs::copy(FLAWED, folder.path().join("api.yaml")).unwrap();
    config(
        "spec = \"api.yaml\"\nsets = [\"rfc9110\"]\n[rules]\n\"rfc9110/*\" = \"off\"\n\"rfc9110/valid-etag\" = \"warning\"\n",
    );
    let out = cassia(folder.path(), &["lint", "--format", "json"]);
    assert_eq!(
        found(&json(&out)),
        ["rfc9110/valid-etag GET /private → 200"]
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        cassia(folder.path(), &["lint", "--fail-on", "warning"])
            .status
            .code(),
        Some(1)
    );

    config("[rules]\n\"rfc9110/etag\" = \"off\"\n");
    let out = cassia(folder.path(), &["rules", "list"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("did you mean `rfc9110/valid-etag`"),
        "{}",
        text(&out)
    );
}

#[test]
fn rules_are_explained() {
    let folder = folder();
    let out = cassia(folder.path(), &["rules", "list", "--json"]);
    let rules = json(&out);
    assert!(rules.as_array().unwrap().len() > 150);
    let out = text(&cassia(folder.path(), &["explain", "rfc9110/valid-etag"]));
    assert!(out.contains("section") && out.contains("Wrong:"), "{out}");
}

#[test]
fn a_running_api_is_tested() {
    let folder = folder();
    let url = shop();
    let out = cassia(
        folder.path(),
        &["test", SHOP, "--target", &url, "--allow-writes"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    // The settings of the example work as well.
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/shop");
    let out = cassia(
        &example,
        &["test", "--target", &url, "--fail-on", "warning"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let nobody = cassia(
        folder.path(),
        &["test", SHOP, "--target", "http://127.0.0.1:1"],
    );
    assert_eq!(nobody.status.code(), Some(2));
    // A secret in a header that is not valid must not be shown.
    let out = cassia(
        folder.path(),
        &["test", SHOP, "--target", &url, "--header", "A: secret99\n"],
    );
    assert!(!text(&out).contains("secret99"));
}

/// Ctrl-C can only be sent like this on Unix.
#[cfg(unix)]
#[test]
fn captured_and_recorded_traffic_have_the_same_findings() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    let folder = folder();
    let url = shop();
    let args = [
        "capture",
        "--target",
        &url,
        "--port",
        "0",
        "--har",
        "out.har",
        "--analyze",
        "--format",
        "json",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_cassia"))
        .args(args)
        .current_dir(folder.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    log.read_line(&mut line).unwrap();
    let address = line
        .split("http://")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    for path in ["/items/7?token=secret99", "/nothing", "/health"] {
        let mut stream = std::net::TcpStream::connect(&address).unwrap();
        write!(stream, "GET {path} HTTP/1.1\r\nHost: {address}\r\nAccept: a/b;q=0.12345\r\nConnection: close\r\n\r\n").unwrap();
        stream.read_to_string(&mut String::new()).unwrap();
    }
    assert!(
        Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1), "{out}");
    let live: serde_json::Value = serde_json::from_str(&out).unwrap();
    let recorded = json(&cassia(
        folder.path(),
        &["analyze", "out.har", "--format", "json"],
    ));
    assert_eq!(live["findings"], recorded["findings"]);
    assert_eq!(live["rules"], recorded["rules"]);
    assert_eq!(live["exchanges"], 3);
    // Nothing was described, so nothing can differ from a description.
    assert!(!found(&live).iter().any(|f| f.starts_with("openapi/")));
    assert!(
        !fs::read_to_string(folder.path().join("out.har"))
            .unwrap()
            .contains("secret99")
    );
    // A recording is never overwritten.
    assert_eq!(cassia(folder.path(), &args).status.code(), Some(2));
}

/// Builds a plugin and returns its library.
fn build(package: &str) -> PathBuf {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let args = [
        "build",
        "--quiet",
        "--package",
        package,
        "--message-format=json",
        "--manifest-path",
        manifest,
    ];
    let out = Command::new(env!("CARGO")).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let target = package.replace('-', "_");
    let text = String::from_utf8(out.stdout).unwrap();
    let mut messages = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok());
    let artifact = messages
        .rfind(|m| m["target"]["name"] == target.as_str())
        .unwrap();
    let files = artifact["filenames"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.as_str());
    files
        .map(PathBuf::from)
        .find(|f| {
            f.extension()
                .is_some_and(|e| e == std::env::consts::DLL_EXTENSION)
        })
        .unwrap()
}

fn plugin(folder: &Path, package: &str) -> String {
    let library = build(package);
    let name = library.file_name().unwrap().to_str().unwrap().to_string();
    fs::copy(&library, folder.join(&name)).unwrap();
    let hash = cassia_plugin::sha256(&fs::read(library).unwrap());
    format!("[[plugins]]\npath = \"{name}\"\nsha256 = \"{hash}\"\n")
}

#[test]
fn plugins_run() {
    let folder = folder();
    let config = plugin(folder.path(), "example-plugin");
    fs::write(folder.path().join("cassia.toml"), &config).unwrap();
    let out = cassia(folder.path(), &["lint", SHOP, "--format", "json"]);
    let found = found(&json(&out));
    assert!(
        found.contains(&"acme/caching GET /health → 200".to_string()),
        "{found:?}"
    );

    let hash = config.split('"').nth(3).unwrap();
    fs::write(
        folder.path().join("cassia.toml"),
        config.replace(hash, &"0".repeat(64)),
    )
    .unwrap();
    let out = cassia(folder.path(), &["lint", SHOP]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("SHA-256"));
}

#[test]
fn a_broken_plugin_does_not_hide_other_findings() {
    let folder = folder();
    let entry = |attack: &str| {
        serde_json::json!({
            "startedDateTime": "2026-01-01T00:00:00Z",
            "request": { "method": "GET", "url": "http://a.test/", "httpVersion": "HTTP/1.1",
                "headers": [{ "name": "Host", "value": "a.test" }, { "name": "attack", "value": attack }] },
            "response": { "status": 200, "httpVersion": "HTTP/1.1", "headers": [{ "name": "ETag", "value": "bad" }], "content": {} }
        })
    };
    let har = serde_json::json!({ "log": { "version": "1.2", "entries": [entry("hello"), entry("crash")] } });
    fs::write(folder.path().join("t.har"), har.to_string()).unwrap();
    fs::write(
        folder.path().join("cassia.toml"),
        plugin(folder.path(), "hostile-plugin"),
    )
    .unwrap();
    let out = cassia(folder.path(), &["analyze", "t.har", "--format", "json"]);
    assert_eq!(out.status.code(), Some(2));
    let report = json(&out);
    assert!(
        found(&report)
            .iter()
            .any(|f| f.starts_with("rfc9110/valid-etag"))
    );
    assert!(
        report["problems"][0]
            .as_str()
            .unwrap()
            .contains("was stopped")
    );
}
