//! Measures the list with 100,000 requests, for the budgets in the brief:
//! `cargo run --release --example fill`

use std::io::Write as _;
use std::sync::Arc;
use std::time::Instant;

use sayswhat_core::authority::Authority;
use sayswhat_core::places::Places;
use sayswhat_core::proxy::{Engine, Options, Scope};
use sayswhat_core::session::Session;
use sayswhat_core::traffic::{Kind, Limits, Source, Start, State, Version};
use serde_json::json;

const REQUESTS: u32 = 100_000;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let place = |name| home.path().join(name);
    let places = Places {
        data: place("data"),
        config: place("config"),
        state: place("state"),
        cache: place("cache"),
    };
    let options = Options {
        storage: home.path().to_owned(),
        limits: Limits::default(),
        scope: Scope::default(),
        trust: Vec::new(),
    };
    let engine = Arc::new(Engine::start(0, Authority::temporary()?, options).await?);
    let traffic = Arc::clone(engine.traffic());
    for number in 0..REQUESTS {
        let id = traffic.begin(Start {
            client: None,
            source: Source::Client,
            kind: Kind::Http,
            method: "GET".into(),
            scheme: "https",
            host: format!("api{}.example.test", number % 20),
            port: 443,
            path: format!("/v1/orders/{number}/items?page={}", number % 7),
            version: Version::Http2,
        });
        let head = traffic.store(b":method: GET\r\naccept: application/json\r\n\r\n");
        traffic.append(id, format!("{{\"order\":{number}}}").as_bytes(), |row| {
            Some(&mut row.answer.body)
        });
        traffic.update(id, |row| {
            row.request.head = head;
            row.status = 200;
            row.finish(State::Done);
        });
    }
    let session = Session::new(engine, places)?;
    for (name, words, column) in [
        ("the whole list", "", "id"),
        ("a filter on the address", "orders/99 -page=3", "id"),
        ("the next page of it", "orders/99 -page=3", "id"),
        ("sorted by path", "orders/99 -page=3", "path"),
        ("sorted by time", "", "time"),
    ] {
        let question = json!({ "filter": words, "column": column, "from": 0, "count": 60 });
        let clock = Instant::now();
        let answer = session.call("list", question).await?;
        let time = clock.elapsed().as_secs_f64() * 1000.0;
        writeln!(
            std::io::stdout(),
            "{name:<26}{time:>8.1} ms, {} found",
            answer["found"]
        )?;
    }
    let clock = Instant::now();
    let mut left = 1;
    while left > 0 {
        let question = json!({ "filter": "body:\"order\":99", "from": 0, "count": 60 });
        left = session.call("list", question).await?["searching"]
            .as_u64()
            .unwrap_or(0);
    }
    writeln!(
        std::io::stdout(),
        "{:<26}{:>8.1} ms",
        "all bodies searched",
        clock.elapsed().as_secs_f64() * 1000.0
    )?;
    Ok(())
}
