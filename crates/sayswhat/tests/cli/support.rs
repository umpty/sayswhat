use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const URL: &str = "SAYSWHAT_TEST_URL";
const CODE: &str = "SAYSWHAT_TEST_CODE";

/// Sends one request through the proxy of its environment, and ends with the code it was given.
pub(crate) fn client() {
    let Ok(url) = std::env::var(URL) else {
        return;
    };
    if !url.is_empty() {
        for name in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"] {
            let bundle =
                std::fs::read_to_string(std::env::var(name).expect("a bundle")).expect("a file");
            assert!(bundle.contains("BEGIN CERTIFICATE") && !bundle.contains("PRIVATE"));
        }
        assert!(std::env::var_os("NO_PROXY").is_none());
        let proxy = std::env::var("http_proxy").expect("a proxy");
        let address: SocketAddr = proxy
            .trim_start_matches("http://")
            .parse()
            .expect("an address");
        assert!(address.ip().is_loopback());
        let answer = ask(address, &url);
        writeln!(std::io::stdout(), "got {answer}").expect("an output");
    }
    let code = std::env::var(CODE)
        .ok()
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    std::process::exit(code);
}

pub(crate) fn ask(proxy: SocketAddr, url: &str) -> String {
    let mut stream = TcpStream::connect(proxy).expect("the proxy");
    let body = r#"{"password":"hunter29"}"#;
    let request = format!(
        "POST {url} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abcdefgh1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("a connection");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    answer
}

/// Answers every request with the same page, and closes.
pub(crate) fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut length = 0;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 2 {
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0; length];
                _ = reader.read_exact(&mut body);
                let answer = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=cookie-value\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello";
                _ = reader.get_mut().write_all(answer);
            });
        }
    });
    address
}

pub(crate) struct Home(pub(crate) tempfile::TempDir);

impl Home {
    pub(crate) fn new() -> Self {
        Self(tempfile::tempdir().expect("a directory"))
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    /// The program with places of its own, so that nothing of the user is touched.
    pub(crate) fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sayswhat"));
        for name in [
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            command.env(name, self.path(name));
        }
        command.stdin(Stdio::null());
        command
    }

    pub(crate) fn go(&self, arguments: &[&str]) -> Done {
        self.command()
            .args(arguments)
            .output()
            .expect("the program")
            .into()
    }

    /// Runs the client above, which asks for this address and ends with this code.
    pub(crate) fn run(&self, options: &[&str], url: &str, code: u8) -> Done {
        let me = std::env::current_exe().expect("this test");
        let mut command = self.command();
        command.arg("run").args(options).arg("--").arg(me).args([
            "client",
            "--exact",
            "--nocapture",
        ]);
        command.env(URL, url).env(CODE, code.to_string());
        command.output().expect("the program").into()
    }
}

#[derive(Debug)]
pub(crate) struct Done {
    pub(crate) code: Option<i32>,
    pub(crate) out: String,
    pub(crate) err: String,
}

impl From<Output> for Done {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code(),
            out: String::from_utf8(output.stdout).expect("text"),
            err: String::from_utf8(output.stderr).expect("text"),
        }
    }
}

pub(crate) fn read(path: &Path) -> String {
    std::fs::read_to_string(path).expect("a file")
}
