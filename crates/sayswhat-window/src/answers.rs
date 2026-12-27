//! What the page gets for an address: its own files, the answers of the core, and images.

use std::borrow::Cow;

use sayswhat_core::har::Secrets;
use sayswhat_core::session::{Refused, Session};
use sayswhat_core::traffic::Side;
use serde_json::{Value, json};
use wry::http::{Request, Response, StatusCode};

use crate::ask::{Asker, Question};

const PAGE: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/page.rs"));

pub(crate) type Answer = Response<Cow<'static, [u8]>>;

fn kind(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn answer(status: StatusCode, kind: &'static str, body: impl Into<Cow<'static, [u8]>>) -> Answer {
    let mut answer = Response::new(body.into());
    *answer.status_mut() = status;
    let headers = answer.headers_mut();
    headers.insert("content-type", kind.parse().expect("a type of this file"));
    headers.insert("x-content-type-options", "nosniff".parse().expect("a word"));
    headers.insert("cache-control", "no-store".parse().expect("a word"));
    answer
}

/// Answers one request of the page.
pub(crate) async fn respond(session: &Session, asker: &Asker, request: Request<Vec<u8>>) -> Answer {
    let path = request.uri().path().to_owned();
    if let Some(name) = path.strip_prefix("/call/") {
        let question = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
        return match call(session, asker, name, question).await {
            Ok(value) => answer(
                StatusCode::OK,
                "application/json",
                value.to_string().into_bytes(),
            ),
            Err(refused) => answer(
                StatusCode::BAD_REQUEST,
                "text/plain; charset=utf-8",
                refused.to_string().into_bytes(),
            ),
        };
    }
    if let Some(rest) = path.strip_prefix("/image/") {
        let image = rest
            .split_once('/')
            .and_then(|(id, side)| session.image(id.parse().ok()?, side_of(side)?));
        return match image {
            Some((kind, body)) => answer(StatusCode::OK, kind, body),
            None => answer(StatusCode::NOT_FOUND, "text/plain", &b""[..]),
        };
    }
    let name = match path.trim_start_matches('/') {
        "" => "index.html",
        name => name,
    };
    match PAGE.iter().find(|(known, _)| *known == name) {
        Some((_, body)) => answer(StatusCode::OK, kind(name), *body),
        None => answer(StatusCode::NOT_FOUND, "text/plain", &b""[..]),
    }
}

fn side_of(name: &str) -> Option<Side> {
    match name {
        "request" => Some(Side::Request),
        "answer" => Some(Side::Answer),
        _ => None,
    }
}

/// Commands that need a file go through a dialog of the system, so the page never names a file
/// that is written or opened.
async fn call(
    session: &Session,
    asker: &Asker,
    name: &str,
    question: Value,
) -> Result<Value, Refused> {
    match name {
        "save_har" => {
            let secrets = if question["secrets"] == true {
                Secrets::Keep
            } else {
                Secrets::Hide
            };
            let name = match secrets {
                Secrets::Keep => "requests-with-secrets.har",
                Secrets::Hide => "requests.har",
            };
            let Some(path) = asker.ask(Question::Save(name.into())).await else {
                return Ok(Value::Null);
            };
            let words = question["filter"].as_str().unwrap_or_default();
            session
                .save_har(&path, words, secrets)
                .map(|written| json!(written))
        }
        "open_har" => match asker.ask(Question::Open("HAR", &["har", "json"])).await {
            Some(path) => session.load_har(&path).map(|loaded| json!(loaded)),
            None => Ok(Value::Null),
        },
        "choose_file" => {
            let path = asker.ask(Question::Open("Files", &["*"])).await;
            Ok(json!(path.map(|path| path.display().to_string())))
        }
        "save_body" => {
            let side = side_of(question["side"].as_str().unwrap_or_default());
            let body = side
                .zip(question["id"].as_u64())
                .and_then(|(side, id)| session.unpacked_body(id, side));
            let body = body.ok_or_else(|| Refused::new("the body is not kept any more"))?;
            if let Some(path) = asker.ask(Question::Save("body".into())).await {
                std::fs::write(&path, body)
                    .map_err(|error| Refused::new(format!("{}: {error}", path.display())))?;
            }
            Ok(Value::Null)
        }
        "save_certificate" => {
            if let Some(path) = asker.ask(Question::Save("sayswhat.cer".into())).await {
                let body = session.engine().authority().pem();
                std::fs::write(&path, body)
                    .map_err(|error| Refused::new(format!("{}: {error}", path.display())))?;
            }
            Ok(Value::Null)
        }
        name => session.call(name, question).await,
    }
}
