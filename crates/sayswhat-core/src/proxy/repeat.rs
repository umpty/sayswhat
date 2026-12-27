//! Sends a request again, as it was or changed.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use super::wire::Wire;
use super::{Client, Engine, H1, H2, http1, http2};
use crate::head::{Field, Fields, Head, is_name, is_value, request_line};
use crate::rules::{is_framing, target};
use crate::traffic::Source;
use crate::upstream::{Reach, Target};

const PATIENCE: Duration = Duration::from_mins(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repeat {
    pub method: String,
    /// The whole address, with `http://` or `https://`.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub http2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepeatError {
    #[error("the address does not start with http:// or https:// and the name of a host")]
    Address,
    #[error("the method is not a word")]
    Method,
    #[error("header {0:?} is not valid")]
    Header(String),
    #[error("the request could not be sent")]
    Send,
}

struct Ready {
    target: Target,
    path: String,
    fields: Fields,
}

fn check(repeat: &Repeat) -> Result<Ready, RepeatError> {
    let from = repeat.url.find("://").ok_or(RepeatError::Address)? + 3;
    let end = repeat.url[from..]
        .find(['/', '?', '#'])
        .map_or(repeat.url.len(), |at| from + at);
    let target = target(&repeat.url[..end]).ok_or(RepeatError::Address)?;
    let rest = repeat.url[end..].split('#').next().unwrap_or_default();
    let path = if rest.starts_with('/') {
        rest.to_owned()
    } else {
        format!("/{rest}")
    };
    if path.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(RepeatError::Address);
    }
    if !is_name(repeat.method.as_bytes()) || repeat.method == "CONNECT" {
        return Err(RepeatError::Method);
    }
    let mut fields = Fields::default();
    for (name, value) in &repeat.headers {
        if name.starts_with(':') || is_framing(name) {
            continue;
        }
        if !is_name(name.as_bytes()) || !is_value(value.as_bytes()) {
            return Err(RepeatError::Header(name.clone()));
        }
        fields.0.push(Field::new(name.clone(), value.clone()));
    }
    Ok(Ready {
        target,
        path,
        fields,
    })
}

impl Engine {
    /// Sends a request and answers its number in the list. The answer arrives there.
    pub async fn repeat(&self, repeat: Repeat) -> Result<u64, RepeatError> {
        let Ready {
            target,
            path,
            mut fields,
        } = check(&repeat)?;
        let (sender, began) = oneshot::channel();
        let client = Client {
            shared: Arc::clone(&self.shared),
            source: Source::Repeat,
            address: Some(Ipv4Addr::LOCALHOST.into()),
            reach: Reach {
                own: self.address,
                near: true,
            },
            began: Arc::new(Mutex::new(Some(sender))),
        };
        let (near, far) = tokio::io::duplex(64 * 1024);
        // HTTP/2 without encryption is only spoken when both sides know it before.
        let versions = if repeat.http2 && target.secure {
            vec![H2.to_vec(), H1.to_vec()]
        } else {
            vec![H1.to_vec()]
        };
        tokio::spawn(async move {
            let replaced = client.rules().may_replace(&target);
            let link = if replaced {
                None
            } else {
                let offered: &[Vec<u8>] = if target.secure { &versions } else { &[] };
                Some(
                    client
                        .connect(&target, offered)
                        .await
                        .map_err(|error| error.to_string()),
                )
            };
            let new = matches!(&link, Some(Ok(link)) if link.version.as_deref() == Some(H2));
            let host = target.authority();
            if new {
                let request = Request::builder()
                    .method(repeat.method.as_str())
                    .uri(format!("{}://{host}{path}", target.scheme()));
                let speak = speak_new(near, request, fields, repeat.body.into());
                _ = tokio::time::timeout(PATIENCE, async {
                    tokio::join!(http2::serve(client, Box::new(far), target, link), speak)
                })
                .await;
            } else {
                if fields.get("host").is_none() {
                    fields.0.insert(0, Field::new("Host", host));
                }
                if !repeat.body.is_empty()
                    || matches!(repeat.method.as_str(), "POST" | "PUT" | "PATCH")
                {
                    fields.set("Content-Length", repeat.body.len().to_string());
                }
                let head = Head::new(format!("{} {path} HTTP/1.1", repeat.method), fields);
                if request_line(&head.first).is_err() {
                    return;
                }
                let speak = speak_old(near, head.to_bytes(), repeat.body.into());
                let serve = http1::serve_fixed(client, Wire::new(Box::new(far)), target, link);
                _ = tokio::time::timeout(PATIENCE, async {
                    tokio::select! { _ = serve => {}, () = speak => {} }
                })
                .await;
            }
        });
        began.await.map_err(|_| RepeatError::Send)
    }
}

async fn speak_old(mut stream: tokio::io::DuplexStream, head: Bytes, body: Bytes) {
    let (mut from, mut to) = tokio::io::split(&mut stream);
    let write = async {
        to.write_all(&head).await?;
        to.write_all(&body).await?;
        to.flush().await
    };
    let read = async {
        let mut buffer = vec![0; 64 * 1024];
        while from.read(&mut buffer).await.unwrap_or(0) > 0 {}
    };
    _ = tokio::join!(write, read);
}

async fn speak_new(
    stream: tokio::io::DuplexStream,
    request: http::request::Builder,
    fields: Fields,
    body: Bytes,
) {
    let Ok((sender, connection)) = h2::client::handshake(stream).await else {
        return;
    };
    let speak = async move {
        let mut request = request.version(http::Version::HTTP_2).body(()).ok()?;
        for field in fields
            .0
            .iter()
            .filter(|field| !field.is("host") && !field.is("connection"))
        {
            let name = http::HeaderName::from_bytes(&field.name).ok()?;
            let value = http::HeaderValue::from_bytes(&field.value).ok()?;
            request.headers_mut().append(name, value);
        }
        let mut sender = sender.ready().await.ok()?;
        let (answer, mut stream) = sender.send_request(request, body.is_empty()).ok()?;
        if !body.is_empty() {
            stream.send_data(body, true).ok()?;
        }
        let mut answer = answer.await.ok()?.into_body();
        while let Some(Ok(part)) = answer.data().await {
            _ = answer.flow_control().release_capacity(part.len());
        }
        Some(())
    };
    tokio::select! { _ = connection => {}, _ = speak => {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repeat(method: &str, url: &str) -> Repeat {
        Repeat {
            method: method.into(),
            url: url.into(),
            headers: vec![
                (":authority".into(), "x".into()),
                ("Content-Length".into(), "9".into()),
                ("A".into(), "b".into()),
            ],
            body: Vec::new(),
            http2: false,
        }
    }

    #[test]
    fn checks_what_a_person_typed() {
        let ready = check(&repeat("GET", "https://a.test?x=1#part")).unwrap();
        assert_eq!(
            (ready.target.to_string(), ready.path.as_str()),
            ("a.test:443".into(), "/?x=1")
        );
        assert_eq!(ready.fields.0.len(), 1);
        for wrong in [
            "a.test",
            "ftp://a.test/",
            "https://",
            "https://a.test/a b",
            "https://a.test/\r\nX: y",
        ] {
            assert_eq!(
                check(&repeat("GET", wrong)).err(),
                Some(RepeatError::Address),
                "{wrong}"
            );
        }
        for wrong in ["", "G ET", "CONNECT"] {
            assert_eq!(
                check(&repeat(wrong, "http://a.test/")).err(),
                Some(RepeatError::Method)
            );
        }
        let mut bad = repeat("GET", "http://a.test/");
        bad.headers.push(("A".into(), "b\nc".into()));
        assert_eq!(check(&bad).err(), Some(RepeatError::Header("A".into())));
    }
}
