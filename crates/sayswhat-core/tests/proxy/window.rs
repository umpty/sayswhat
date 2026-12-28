use std::sync::Arc;

use sayswhat_core::har::Secrets;
use sayswhat_core::places::Places;
use sayswhat_core::session::Session;
use sayswhat_core::traffic::{Side, State};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::support::{After, Proxy, Server, read_until, talk};

const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: a=b; Path=/\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"a\":[1]}";

struct Desk {
    session: Session,
    proxy: Proxy,
    home: tempfile::TempDir,
}

async fn desk() -> Desk {
    let proxy = Proxy::start(&[]).await;
    let home = tempfile::tempdir().expect("a directory");
    let session = Session::new(Arc::clone(&proxy.engine), places(&home)).expect("a session");
    Desk {
        session,
        proxy,
        home,
    }
}

fn places(home: &tempfile::TempDir) -> Places {
    let place = |name| home.path().join(name);
    Places {
        data: place("data"),
        config: place("config"),
        state: place("state"),
        cache: place("cache"),
    }
}

impl Desk {
    async fn call(&self, name: &str, question: Value) -> Value {
        self.session
            .call(name, question)
            .await
            .unwrap_or_else(|why| panic!("{name}: {why}"))
    }

    async fn refuse(&self, name: &str, question: Value) -> String {
        self.session
            .call(name, question)
            .await
            .expect_err("a refusal")
            .to_string()
    }

    async fn ask(&self, port: u16, path: &str) {
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nCookie: c=d\r\n\r\n");
        talk(
            self.proxy.tunnel("localhost", port).await,
            request.as_bytes(),
        )
        .await;
    }
}

#[tokio::test]
async fn lists_searches_and_sorts() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let desk = desk().await;
    for path in ["/b?x=1", "/a", "/c"] {
        desk.ask(server.port(), path).await;
    }
    let paths = |page: &Value| -> Vec<String> {
        let rows = page["rows"].as_array().expect("rows");
        rows.iter()
            .map(|row| row["path"].as_str().expect("a path").to_owned())
            .collect()
    };
    let list = async |words: &str, column: &str, down: bool| {
        desk.call(
            "list",
            json!({ "filter": words, "column": column, "down": down, "from": 0, "count": 50 }),
        )
        .await
    };
    assert_eq!(paths(&list("", "id", false).await), ["/b?x=1", "/a", "/c"]);
    assert_eq!(paths(&list("", "id", true).await), ["/c", "/a", "/b?x=1"]);
    assert_eq!(
        paths(&list("", "path", false).await),
        ["/a", "/b?x=1", "/c"]
    );
    for column in ["method", "host", "status", "type", "size", "time"] {
        assert_eq!(list("", column, false).await["found"], 3);
    }
    assert_eq!(
        paths(&list("-path:/a", "id", false).await),
        ["/b?x=1", "/c"]
    );
    let found = list("body:[1] header:cookie", "id", false).await;
    assert_eq!(
        (&found["found"], &found["searching"]),
        (&json!(3), &json!(0))
    );
    desk.ask(server.port(), "/new").await;
    assert_eq!(
        list("body:[1] header:cookie", "id", false).await["found"],
        4
    );
    assert!(
        desk.refuse(
            "list",
            json!({ "filter": "status:x", "from": 0, "count": 1 })
        )
        .await
        .contains("not a status")
    );
    desk.call("clear", Value::Null).await;
    assert_eq!(list("", "id", false).await["found"], 0);
    assert!(
        desk.refuse("exchange", json!({ "id": 1 }))
            .await
            .contains("not in the list any more")
    );
}

#[tokio::test]
async fn shows_one_exchange() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let desk = desk().await;
    desk.ask(server.port(), "/a?x=%201&y").await;
    let row = desk.call("exchange", json!({ "id": 1 })).await;
    assert_eq!(row["query"], json!([["x", " 1"], ["y", ""]]));
    assert_eq!(row["request"]["cookies"], json!([["c", "d", ""]]));
    assert_eq!(row["answer"]["cookies"], json!([["a", "b", "Path=/"]]));
    assert_eq!(row["answer"]["first"], "HTTP/1.1 200 OK");
    let place = |form: &str| json!({ "id": 1, "side": "answer", "form": form, "from": 0, "count": 10, "text": "1" });
    assert_eq!(
        desk.call("body", place("readable")).await["lines"][1],
        "  \"a\": ["
    );
    assert_eq!(
        desk.call("body", place("plain")).await["lines"],
        json!(["{\"a\":[1]}"])
    );
    assert_eq!(desk.call("body", place("bytes")).await["total"], 1);
    assert_eq!(desk.call("find", place("readable")).await, 2);
    assert!(desk.session.image(1, Side::Answer).is_none());
    assert_eq!(
        desk.session.unpacked_body(1, Side::Answer).unwrap(),
        b"{\"a\":[1]}"
    );
    let curl = desk
        .call("curl", json!({ "id": 1, "secrets": false }))
        .await;
    assert_eq!(curl["hidden"], 1);
    let state = desk.call("state", Value::Null).await;
    assert_eq!(
        (&state["system_proxy"], &state["held"]),
        (&json!(false), &json!([]))
    );
    let news = desk.call("wait", json!({ "revision": 0 })).await;
    assert!(news["revision"].as_u64().unwrap() > 0);
    assert!(
        desk.refuse("nonsense", Value::Null)
            .await
            .contains("no command nonsense")
    );
    let file = desk.home.path().join("a.har");
    let written = desk
        .session
        .save_har(&file, "body:[1]", Secrets::Hide)
        .unwrap();
    assert_eq!(written.requests, 1);
    assert_eq!(desk.session.load_har(&file).unwrap().requests, 1);
}

#[tokio::test]
async fn keeps_rules_and_changes_a_held_request() {
    let server = Server::start(false, b"new", ANSWER, After::Close).await;
    let desk = desk().await;
    let rule = json!({ "name": "stop", "on": true, "method": "", "url": "*", "do": { "hold": { "side": "request" } } });
    desk.call("set_rules", json!({ "rules": [rule] })).await;
    assert_eq!(desk.call("rules", Value::Null).await[0]["name"], "stop");
    let again = Session::new(Arc::clone(&desk.proxy.engine), places(&desk.home)).unwrap();
    assert_eq!(
        again.call("rules", Value::Null).await.unwrap()[0]["name"],
        "stop"
    );
    let empty = json!({ "name": "", "url": "*", "do": { "block": {} } });
    assert!(
        desk.refuse("set_rules", json!({ "rules": [empty] }))
            .await
            .contains("it has no name")
    );

    let mut stream = desk.proxy.tunnel("localhost", server.port()).await;
    stream
        .write_all(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nold")
        .await
        .unwrap();
    desk.proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    let mut draft = desk.call("draft", json!({ "id": 1 })).await;
    assert_eq!(draft["body"], "old");
    draft["body"] = "new".into();
    let mut wrong = draft.clone();
    wrong["headers"] = json!([["Bad Name", "x"]]);
    assert!(
        desk.refuse(
            "release",
            json!({ "do": "change", "id": 1, "draft": wrong })
        )
        .await
        .contains("not valid")
    );
    wrong["headers"] = json!([]);
    wrong["method"] = "".into();
    assert!(
        desk.refuse(
            "release",
            json!({ "do": "change", "id": 1, "draft": wrong })
        )
        .await
        .contains("not valid")
    );
    desk.call(
        "release",
        json!({ "do": "change", "id": 1, "draft": draft }),
    )
    .await;
    assert_eq!(read_until(&mut stream, b"]}").await, ANSWER);
    assert!(server.seen()[0].ends_with(b"\r\n\r\nnew"));
    assert!(
        desk.refuse("release", json!({ "do": "go", "id": 1 }))
            .await
            .contains("does not wait")
    );

    desk.call("set_rules", json!({ "rules": [] })).await;
    let id = desk
        .call("repeat", json!({ "id": 1, "draft": draft }))
        .await
        .as_u64()
        .unwrap();
    assert_eq!(desk.proxy.finished(id).await.status, 200);
    draft["body"] = Value::Null;
    let id = desk
        .call("repeat", json!({ "id": 1, "draft": draft }))
        .await
        .as_u64()
        .unwrap();
    assert_eq!(desk.proxy.finished(id).await.status, 200);
}

#[tokio::test]
async fn makes_a_certificate_for_named_hosts() {
    let desk = desk().await;
    assert!(
        desk.refuse("renew", json!({ "only": ["a b"] }))
            .await
            .contains("not the name of a host")
    );
    let setup = desk
        .call("renew", json!({ "only": ["example.test"] }))
        .await;
    assert_eq!(
        (&setup["card"]["only"], &setup["trusted"]),
        (&json!(["example.test"]), &json!(false))
    );
    desk.call("set_scope", json!({ "only": [], "skip": ["x"] }))
        .await;
    desk.call("allow", json!({ "address": "192.0.2.1", "allowed": true }))
        .await;
    desk.call("system", json!({ "on": false })).await;
    desk.call("network", json!({ "on": false })).await;
    assert_eq!(desk.call("state", Value::Null).await["devices"], json!([]));
}

/// The command is run by a real shell with a real curl, and has to send what was seen.
#[cfg(unix)]
#[tokio::test]
async fn a_copied_command_sends_the_same_request() {
    let desk = desk().await;
    let server = Server::start(false, b"end", ANSWER, After::Close).await;
    let port = server.port();
    let bodies: [&[u8]; 4] = [
        b"plain end",
        b"it's \"$HOME\" `id` \\n @/etc/passwd\nline two & end",
        b"\x00\x01\xffbinary\x1b[2Jend",
        b"@/etc/passwd end",
    ];
    for (at, body) in bodies.iter().enumerate() {
        let head = format!(
            "PUT /a%20b/../c?x=[1]&y='$(id)' HTTP/1.1\r\nHost: localhost:{port}\r\nX-Odd: it's $HOME; \"x\"\r\nX-Empty:\r\nAccept: a/b\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        talk(
            desk.proxy.tunnel("localhost", port).await,
            &[head.as_bytes(), body].concat(),
        )
        .await;
        let id = u64::try_from(at).unwrap() + 1;
        let made = desk
            .call("curl", json!({ "id": id, "secrets": true }))
            .await;
        assert_eq!(made["lacks"], json!([]));
        let command = made["command"].as_str().unwrap().to_owned();
        let done = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(&command)
            .env("HOME", "/wrong")
            .output()
            .await
            .unwrap();
        assert!(done.status.success(), "{command}\n{done:?}");
        let seen = server.seen();
        let lines = |request: &[u8]| {
            let split = request
                .windows(4)
                .position(|end| end == b"\r\n\r\n")
                .unwrap();
            let head = String::from_utf8(request[..split].to_vec()).unwrap();
            let mut lines: Vec<String> = head.lines().map(|line| line.replace(": ", ":")).collect();
            lines.sort();
            (lines, request[split + 4..].to_vec())
        };
        assert_eq!(lines(&seen[at * 2]), lines(&seen[at * 2 + 1]), "{command}");
    }
}

#[tokio::test]
async fn a_held_request_never_goes_to_another_server() {
    let server = Server::start(false, b"old", ANSWER, After::Close).await;
    let desk = desk().await;
    let rule = json!({ "name": "stop", "on": true, "method": "", "url": "*", "do": { "hold": { "side": "request" } } });
    desk.call("set_rules", json!({ "rules": [rule] })).await;
    let mut stream = desk.proxy.tunnel("localhost", server.port()).await;
    stream
        .write_all(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nold")
        .await
        .unwrap();
    desk.proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    let draft = desk.call("draft", json!({ "id": 1 })).await;
    let url = draft["url"].as_str().unwrap().to_owned();
    let (scheme, rest) = url.split_once("://").unwrap();
    let path = &rest[rest.find('/').unwrap()..];
    for other in [
        format!("{scheme}://elsewhere.test:{}{path}", server.port()),
        format!("{scheme}://localhost:1{path}"),
        format!("https://localhost:{}{path}", server.port()),
        "/only-a-path".to_owned(),
    ] {
        let mut changed = draft.clone();
        changed["url"] = other.clone().into();
        let said = desk
            .refuse(
                "release",
                json!({ "do": "change", "id": 1, "draft": changed }),
            )
            .await;
        assert!(said.contains("scheme, host or port"), "{other}: {said}");
    }
    assert_eq!(server.seen(), Vec::<Vec<u8>>::new());
    let mut changed = draft.clone();
    changed["url"] = format!("{scheme}://{}/other", &rest[..rest.find('/').unwrap()]).into();
    desk.call(
        "release",
        json!({ "do": "change", "id": 1, "draft": changed }),
    )
    .await;
    assert_eq!(read_until(&mut stream, b"]}").await, ANSWER);
    assert!(server.seen()[0].starts_with(b"POST /other HTTP/1.1"));
}

#[tokio::test]
async fn what_sayswhat_writes_it_can_read_again() {
    let page: &'static [u8] = Box::leak(
        br#"{"visit":1798477349,"code":"export default function","site":"www.example.com","required":["email","password","username"],"username":"ann"}"#
            .to_vec()
            .into_boxed_slice(),
    );
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        page.len()
    );
    let answer: &'static [u8] = Box::leak([head.as_bytes(), page].concat().into_boxed_slice());
    let server = Server::start(false, b"\r\n\r\n", answer, After::Close).await;
    let desk = desk().await;
    for cookie in [
        "site=localhost; lang=example; theme=default; visit=1798477349",
        "password=localhost; token=example",
        "none=1",
    ] {
        let request = format!(
            "GET /a?next=http://www.example.com/x HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"
        );
        talk(
            desk.proxy.tunnel("localhost", server.port()).await,
            request.as_bytes(),
        )
        .await;
    }
    let file = desk.home.path().join("export.har");
    let written = desk.session.save_har(&file, "", Secrets::Hide).unwrap();
    assert_eq!(written.requests, 3);
    let loaded = desk.session.load_har(&file).unwrap();
    assert_eq!((loaded.requests, loaded.skipped), (3, 0));
    let text = std::fs::read_to_string(&file).unwrap();
    for kept in [
        "http://localhost:",
        "www.example.com",
        "export default function",
        "\"username\":\"ann\"",
        "\"required\":[\"email\",\"password\",\"username\"]",
        "\"visit\":",
    ] {
        assert!(
            text.contains(kept.replace('"', "\\\"").as_str()) || text.contains(kept),
            "{kept}"
        );
    }
}
