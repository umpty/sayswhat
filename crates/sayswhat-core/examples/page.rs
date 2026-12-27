//! Serves the page of the window to a browser, for its tests and for working on it. The window
//! itself has no server.
//!
//! `cargo run --example page -- <directory of the built page>` prints the address of the page, that
//! of the proxy, and that of a server to ask for something.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sayswhat_core::authority::Authority;
use sayswhat_core::har::Secrets;
use sayswhat_core::places::Places;
use sayswhat_core::proxy::{Engine, Options, Scope};
use sayswhat_core::session::Session;
use sayswhat_core::traffic::{Limits, Side};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

type Failure = Box<dyn std::error::Error + Send + Sync>;

struct Asked {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read(stream: &mut BufReader<TcpStream>) -> Result<Option<Asked>, Failure> {
    let mut first = String::new();
    if stream.read_line(&mut first).await? == 0 {
        return Ok(None);
    }
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? <= 2 {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse()?;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok(Some(Asked { method, path, body }))
}

async fn write(
    stream: &mut BufReader<TcpStream>,
    status: u16,
    kind: &str,
    more: &str,
    body: &[u8],
) -> Result<(), Failure> {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{more}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(stream.flush().await?)
}

async fn page(session: Arc<Session>, root: Arc<PathBuf>, stream: TcpStream) -> Result<(), Failure> {
    let mut stream = BufReader::new(stream);
    while let Some(asked) = read(&mut stream).await? {
        let path = asked.path.split('?').next().unwrap_or_default();
        if let Some(name) = path.strip_prefix("/call/") {
            let question = serde_json::from_slice(&asked.body)?;
            let answer = match name {
                // The window asks a person for the file. Here it is always the same one.
                "save_har" => save(&session, &root, &question),
                "open_har" => session
                    .load_har(&root.join("saved-secrets.har"))
                    .map(|loaded| serde_json::json!(loaded)),
                "choose_file" => Ok("/tmp/chosen.json".into()),
                "save_body" | "save_certificate" | "browser" | "system" | "network" | "trust" => {
                    Ok(serde_json::Value::Null)
                }
                name => session.call(name, question).await,
            };
            match answer {
                Ok(value) => {
                    write(
                        &mut stream,
                        200,
                        "application/json",
                        "",
                        value.to_string().as_bytes(),
                    )
                    .await?;
                }
                Err(refused) => {
                    write(
                        &mut stream,
                        400,
                        "text/plain",
                        "",
                        refused.to_string().as_bytes(),
                    )
                    .await?;
                }
            }
        } else if let Some(rest) = path.strip_prefix("/image/") {
            let (id, side) = rest.split_once('/').unwrap_or_default();
            let side = if side == "request" {
                Side::Request
            } else {
                Side::Answer
            };
            match session.image(id.parse()?, side) {
                Some((kind, body)) => {
                    write(
                        &mut stream,
                        200,
                        kind,
                        "X-Content-Type-Options: nosniff\r\n",
                        &body,
                    )
                    .await?;
                }
                None => write(&mut stream, 404, "text/plain", "", b"").await?,
            }
        } else {
            let name = if path == "/" {
                "index.html"
            } else {
                path.trim_start_matches('/')
            };
            let kind = match Path::new(name).extension().and_then(|end| end.to_str()) {
                Some("html") => "text/html; charset=utf-8",
                Some("css") => "text/css; charset=utf-8",
                Some("js") => "text/javascript; charset=utf-8",
                _ => "application/octet-stream",
            };
            match std::fs::read(root.join(name)) {
                Ok(body) if !name.contains("..") => {
                    write(&mut stream, 200, kind, "", &body).await?;
                }
                _ => write(&mut stream, 404, "text/plain", "", b"").await?,
            }
        }
    }
    Ok(())
}

fn save(
    session: &Session,
    root: &Path,
    question: &serde_json::Value,
) -> Result<serde_json::Value, sayswhat_core::session::Refused> {
    let secrets = if question["secrets"] == true {
        Secrets::Keep
    } else {
        Secrets::Hide
    };
    let words = question["filter"].as_str().unwrap_or_default();
    let written = session.save_har(&root.join("saved-secrets.har"), words, secrets)?;
    Ok(serde_json::json!(written))
}

/// A server with an answer of every kind. What it is asked in `/say/` is what it says.
async fn origin(stream: TcpStream) -> Result<(), Failure> {
    let mut stream = BufReader::new(stream);
    while let Some(asked) = read(&mut stream).await? {
        let path = asked.path.split('?').next().unwrap_or_default();
        let json = "application/json";
        match path {
            "/json" => write(&mut stream, 200, json, "Set-Cookie: sid=abc; HttpOnly\r\n", br#"{"name":"Ann","orders":[1,2.50,true,null],"note":"a \"word\""}"#).await?,
            "/image" => write(&mut stream, 200, "image/png", "", DOT).await?,
            "/large" => {
                let lines: Vec<String> = (0..200_000).map(|line| format!("line {line} of many")).collect();
                write(&mut stream, 200, "text/plain", "", lines.join("\n").as_bytes()).await?;
            }
            "/missing" => write(&mut stream, 404, json, "", br#"{"error":"not found"}"#).await?,
            "/broken" => write(&mut stream, 500, "text/html", "", b"<h1>Broken</h1>").await?,
            "/hostile" => write(&mut stream, 200, "text/html", "X-Bad: <img src=x onerror=alert(1)>\r\nSet-Cookie: <b>=<script>alert(1)</script>\r\n", HOSTILE.as_bytes()).await?,
            "/echo" => write(&mut stream, 200, json, "", &asked.body).await?,
            "/socket" => {
                stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello\x81\x0b{\"a\":[1,2]}").await?;
                stream.flush().await?;
                let mut rest = Vec::new();
                _ = stream.read_to_end(&mut rest).await;
                return Ok(());
            }
            _ => write(&mut stream, 200, "text/plain", "", asked.method.as_bytes()).await?,
        }
    }
    Ok(())
}

const HOSTILE: &str = "<script>document.title='taken'</script><img src=x onerror=\"document.title='taken'\">\u{202e}hidden\u{1b}[2J</pre></textarea>";

const DOT: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\0\0\0\rIDATx\x9cc\xf8\xcf\xc0\xf0\x1f\0\x05\0\x01\xff\x89\x99=\x1d\0\0\0\0IEND\xaeB`\x82";

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("the directory of the page is missing")?,
    );
    let home = tempfile::tempdir()?;
    let places = Places {
        data: home.path().join("data"),
        config: home.path().join("config"),
        state: home.path().join("state"),
        cache: home.path().to_owned(),
    };
    let options = Options {
        storage: home.path().to_owned(),
        limits: Limits::default(),
        scope: Scope::default(),
        trust: Vec::new(),
    };
    let engine =
        Arc::new(Engine::start(0, Authority::load_or_create(&places.data)?, options).await?);
    let session = Arc::new(Session::new(Arc::clone(&engine), places)?);
    let window = TcpListener::bind("127.0.0.1:0").await?;
    let server = TcpListener::bind("127.0.0.1:0").await?;
    writeln!(
        std::io::stdout(),
        "{} {} {}",
        window.local_addr()?,
        engine.address(),
        server.local_addr()?
    )?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = server.accept().await {
            tokio::spawn(origin(stream));
        }
    });
    let root = Arc::new(root);
    while let Ok((stream, _)) = window.accept().await {
        tokio::spawn(page(Arc::clone(&session), Arc::clone(&root), stream));
    }
    Ok(())
}
