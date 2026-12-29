//! Content negotiation and authentication parameters.

use std::collections::HashSet;

use cassia_core::grammar::{self, split_list, split_outside_quotes};
use cassia_core::rule::{RuleDef, TRAFFIC};
use cassia_core::{Exchange, Message};
use http::HeaderName;
use http::header::*;

use crate::{m, need, s};

const WEIGHTED: [HeaderName; 5] = [ACCEPT, ACCEPT_CHARSET, ACCEPT_ENCODING, ACCEPT_LANGUAGE, TE];

/// All `q` values of a field value.
fn weights(value: &str) -> impl Iterator<Item = &str> {
    split_list(value).flat_map(|member| {
        split_outside_quotes(member, b';').skip(1).filter_map(|p| {
            let (name, value) = p.split_once('=')?;
            name.eq_ignore_ascii_case("q").then_some(value)
        })
    })
}

/// Whether `Accept-Encoding` allows a coding.
fn accepts(x: &Exchange, coding: &str) -> bool {
    let plain = |c: &str| c.strip_prefix("x-").unwrap_or(c).to_ascii_lowercase();
    let mut star = false;
    for member in x.request.headers.list(&ACCEPT_ENCODING) {
        let name = member
            .split(';')
            .next()
            .map(grammar::trim)
            .unwrap_or_default();
        let refused = weights(member).any(|q| q.trim_start_matches(['0', '.']).is_empty());
        if plain(name) == plain(coding) {
            return !refused;
        }
        star |= name == "*" && !refused;
    }
    star
}

const CHALLENGES: [HeaderName; 4] = [
    AUTHORIZATION,
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    WWW_AUTHENTICATE,
];

fn all_challenges(message: &Message) -> impl Iterator<Item = grammar::Challenge<'_>> {
    CHALLENGES
        .iter()
        .flat_map(|n| message.headers.values(n))
        .filter_map(grammar::challenges)
        .flatten()
}

pub fn rules() -> Vec<RuleDef> {
    vec![
        m(
            "weight",
            "12.4.2",
            &["12.4.2#1"],
            "Weights are numbers from 0 to 1 with at most three decimals.",
        )
        .client()
        .modes(TRAFFIC)
        .when(|x| WEIGHTED.iter().any(|n| x.request.headers.get(n).is_some()))
        .check(|x| {
            for name in &WEIGHTED {
                let mut all = x.request.headers.values(name).flat_map(weights);
                if let Some(bad) = all.find(|q| !grammar::is_qvalue(q)) {
                    return Err(format!("{name} has the weight {bad}"));
                }
            }
            Ok(())
        })
        .good("GET / | Accept: text/html;q=0.125 => 200")
        .bad("GET / | Accept: text/html;q=0.1234 => 200"),
        s(
            "weight-last",
            "12.5.1",
            &["12.5.1#1"],
            "In Accept, `q` should come after all other parameters.",
        )
        .client()
        .modes(TRAFFIC)
        .on_request(&ACCEPT)
        .check(|x| {
            let early = x.request.headers.list(&ACCEPT).any(|member| {
                let names = split_outside_quotes(member, b';')
                    .skip(1)
                    .filter_map(|p| p.split_once('='))
                    .map(|(n, _)| n);
                let names: Vec<&str> = names.collect();
                names
                    .iter()
                    .position(|n| n.eq_ignore_ascii_case("q"))
                    .is_some_and(|i| i + 1 < names.len())
            });
            need(!early, "a parameter follows `q`")
        })
        .good("GET / | Accept: text/html;level=1;q=0.5 => 200")
        .bad("GET / | Accept: text/html;q=0.5;level=1 => 200"),
        s(
            "coding-not-accepted",
            "12.5.3",
            &["12.5.3#1"],
            "If no coding is acceptable, the content should be sent without one.",
        )
        .modes(TRAFFIC)
        .on_response(&CONTENT_ENCODING)
        .when(|x| x.class(2) && x.request.headers.list(&ACCEPT_ENCODING).next().is_some())
        .check(|x| {
            let bad = x
                .response
                .headers
                .list(&CONTENT_ENCODING)
                .find(|c| !c.eq_ignore_ascii_case("identity") && !accepts(x, c));
            bad.map_or(Ok(()), |c| {
                Err(format!(
                    "the content is encoded with {c}, which the request does not accept"
                ))
            })
        })
        .good("GET / | Accept-Encoding: gzip => 200 | Content-Encoding: gzip")
        .bad("GET / | Accept-Encoding: br, gzip;q=0 => 200 | Content-Encoding: gzip"),
        m(
            "unsupported-media-codings",
            "12.5.3",
            &["12.5.3#2"],
            "A 415 response must only have Accept-Encoding if the content coding was the reason.",
        )
        .modes(TRAFFIC)
        .status(&[415])
        .on_response(&ACCEPT_ENCODING)
        .check(|x| {
            need(
                x.request.headers.has(&CONTENT_ENCODING),
                "the request had no content coding, but the response has Accept-Encoding",
            )
        })
        .good(
            "POST / | Content-Encoding: br | Content-Type: a/b || a => 415 | Accept-Encoding: gzip",
        )
        .bad("POST / | Content-Type: a/b || a => 415 | Accept-Encoding: gzip"),
        m(
            "repeated-auth-parameter",
            "11.2",
            &["11.2#1"],
            "A parameter must occur once per challenge.",
        )
        .sender()
        .when(|x| x.sent().any(|(_, m)| all_challenges(m).next().is_some()))
        .check(|x| {
            for (side, message) in x.sent() {
                for challenge in all_challenges(message) {
                    let mut seen = HashSet::new();
                    let twice = challenge
                        .params
                        .iter()
                        .find(|(n, _)| !seen.insert(n.to_ascii_lowercase()));
                    if let Some((name, _)) = twice {
                        return Err(format!("a challenge in the {side} has {name} twice"));
                    }
                }
            }
            Ok(())
        })
        .good("GET / => 401 | WWW-Authenticate: Bearer realm=\"a\", error=\"b\"")
        .bad("GET / => 401 | WWW-Authenticate: Bearer realm=\"a\", realm=\"b\""),
        m(
            "realm-not-quoted",
            "11.5",
            &["11.5#1"],
            "The realm must be sent as a quoted string.",
        )
        .sender()
        .when(|x| {
            x.sent().any(|(_, m)| {
                all_challenges(m).any(|c| {
                    c.params
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case("realm"))
                })
            })
        })
        .check(|x| {
            let bare = x.sent().any(|(_, m)| {
                all_challenges(m).any(|c| {
                    c.params
                        .iter()
                        .any(|(n, v)| n.eq_ignore_ascii_case("realm") && !v.starts_with('"'))
                })
            });
            need(!bare, "the realm has no quotes")
        })
        .good("GET / => 401 | WWW-Authenticate: Basic realm=\"a\"")
        .bad("GET / => 401 | WWW-Authenticate: Basic realm=a"),
    ]
}
