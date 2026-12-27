//! Servers that keep every byte they get, and clients that send exactly what they are told.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sayswhat_core::authority::Authority;
use sayswhat_core::proxy::{Engine, Options, Scope};
use sayswhat_core::rules::{Action, Rule, Rules};
use sayswhat_core::traffic::{Exchange, Limits, State};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(crate) const PATIENCE: Duration = Duration::from_secs(60);

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A certificate for `localhost` that no system trusts.
pub(crate) struct Identity {
    pub(crate) certificate: CertificateDer<'static>,
    key: KeyPair,
}

impl Identity {
    pub(crate) fn new(host: &str) -> Self {
        let key = KeyPair::generate().expect("a key");
        let params = CertificateParams::new(vec![host.to_owned()]).expect("a name");
        let certificate = params
            .self_signed(&key)
            .expect("a certificate")
            .der()
            .clone();
        Self { certificate, key }
    }

    pub(crate) fn acceptor(&self, versions: &[&[u8]]) -> TlsAcceptor {
        let key = PrivateKeyDer::Pkcs8(self.key.serialize_der().into());
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![self.certificate.clone()], key)
            .expect("a certificate with its key");
        config.alpn_protocols = versions.iter().map(|version| version.to_vec()).collect();
        TlsAcceptor::from(Arc::new(config))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A server that reads until `until` was seen, keeps it, answers with fixed bytes and ends.
pub(crate) struct Server {
    pub(crate) address: SocketAddr,
    pub(crate) seen: Arc<Mutex<Vec<Vec<u8>>>>,
    pub(crate) identity: Option<Identity>,
}

pub(crate) enum After {
    Close,
    Stay,
}

impl Server {
    pub(crate) async fn start(
        secure: bool,
        until: &'static [u8],
        answer: &'static [u8],
        after: After,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let address = listener.local_addr().expect("an address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let identity = secure.then(|| Identity::new("localhost"));
        let acceptor = identity
            .as_ref()
            .map(|identity| identity.acceptor(&[b"http/1.1"]));
        let stay = matches!(after, After::Stay);
        let keep = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, keep) = (acceptor.clone(), Arc::clone(&keep));
                tokio::spawn(async move {
                    let mut stream: Box<dyn Stream> = match acceptor {
                        Some(acceptor) => match acceptor.accept(socket).await {
                            Ok(stream) => Box::new(stream),
                            Err(_) => return,
                        },
                        None => Box::new(socket),
                    };
                    loop {
                        let mut got = Vec::new();
                        while !got.ends_with(until) {
                            let mut buffer = [0; 4096];
                            match stream.read(&mut buffer).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => got.extend_from_slice(&buffer[..read]),
                            }
                        }
                        keep.lock().expect("the lock").push(got);
                        if stream.write_all(answer).await.is_err() || stream.flush().await.is_err()
                        {
                            return;
                        }
                        if !stay {
                            _ = stream.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });
        Self {
            address,
            seen,
            identity,
        }
    }

    pub(crate) fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().expect("the lock").clone()
    }

    pub(crate) fn port(&self) -> u16 {
        self.address.port()
    }
}

pub(crate) struct Proxy {
    pub(crate) engine: Arc<Engine>,
    root: CertificateDer<'static>,
}

impl Proxy {
    pub(crate) async fn start(trust: &[&Server]) -> Self {
        let trust = trust
            .iter()
            .filter_map(|server| server.identity.as_ref())
            .map(|identity| identity.certificate.clone());
        Self::with(trust.collect(), Limits::default(), Scope::default()).await
    }

    pub(crate) async fn with(
        trust: Vec<CertificateDer<'static>>,
        limits: Limits,
        scope: Scope,
    ) -> Self {
        let authority = Authority::temporary().expect("an authority");
        let root =
            CertificateDer::from_pem_slice(authority.pem().as_bytes()).expect("its certificate");
        let options = Options {
            storage: std::env::temp_dir(),
            limits,
            scope,
            trust,
        };
        let engine = Engine::start(0, authority, options).await.expect("a proxy");
        Self {
            engine: Arc::new(engine),
            root,
        }
    }

    pub(crate) async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.engine.address())
            .await
            .expect("the proxy")
    }

    /// A tunnel to a port of this machine.
    pub(crate) async fn tunnel(&self, host: &str, port: u16) -> TcpStream {
        let mut stream = self.connect().await;
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("a tunnel");
        let mut answer = [0; 39];
        stream.read_exact(&mut answer).await.expect("an answer");
        assert_eq!(&answer, b"HTTP/1.1 200 Connection established\r\n\r\n");
        stream
    }

    /// An encrypted connection through a tunnel, that trusts the proxy only.
    pub(crate) async fn secure(
        &self,
        port: u16,
        versions: &[&[u8]],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tunnel = self.tunnel("localhost", port).await;
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).expect("a root");
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = versions.iter().map(|version| version.to_vec()).collect();
        let name = ServerName::try_from("localhost").expect("a name");
        TlsConnector::from(Arc::new(config))
            .connect(name, tunnel)
            .await
            .expect("the certificate of the proxy")
    }

    pub(crate) fn rules(&self, rules: Vec<(&str, Action)>) {
        let rules = rules
            .into_iter()
            .enumerate()
            .map(|(at, (url, action))| Rule {
                name: format!("rule {at}"),
                on: true,
                method: String::new(),
                url: url.into(),
                action,
            });
        self.engine
            .set_rules(Rules::new(rules.collect()).expect("rules"));
    }

    pub(crate) fn list(&self) -> Vec<Exchange> {
        let mut list = Vec::new();
        self.engine.traffic().visit(|row| list.push(row.clone()));
        list
    }

    /// Waits until an exchange is as wanted.
    pub(crate) async fn until(&self, id: u64, wanted: impl Fn(&Exchange) -> bool) -> Exchange {
        let mut changes = self.engine.traffic().watch();
        let wait = async {
            loop {
                if let Some(row) = self.engine.traffic().get(id)
                    && wanted(&row)
                {
                    return row;
                }
                changes.changed().await.expect("a running proxy");
            }
        };
        timeout(PATIENCE, wait)
            .await
            .unwrap_or_else(|_| panic!("{:?}", self.engine.traffic().get(id)))
    }

    pub(crate) async fn finished(&self, id: u64) -> Exchange {
        self.until(id, |row| !row.is_open()).await
    }

    pub(crate) async fn failure(&self, id: u64) -> String {
        match self.finished(id).await.state {
            State::Failed(why) => why,
            other => panic!("{other:?}"),
        }
    }

    pub(crate) fn body(&self, stored: &sayswhat_core::traffic::Stored) -> Vec<u8> {
        self.engine
            .traffic()
            .read(stored, usize::MAX)
            .expect("what was stored")
    }
}

/// Sends bytes and reads everything until the other side ends.
pub(crate) async fn talk(mut stream: impl Stream, bytes: &[u8]) -> Vec<u8> {
    stream.write_all(bytes).await.expect("a connection");
    stream.flush().await.expect("a connection");
    read_all(&mut stream).await
}

pub(crate) async fn read_all(stream: &mut (impl Stream + ?Sized)) -> Vec<u8> {
    let mut all = Vec::new();
    // An end without a goodbye is what some of these tests look for.
    _ = timeout(PATIENCE, stream.read_to_end(&mut all))
        .await
        .expect("an end");
    all
}

pub(crate) async fn read_until(stream: &mut (impl Stream + ?Sized), end: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    let wait = async {
        while !all.ends_with(end) {
            let mut byte = [0];
            if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                break;
            }
            all.push(byte[0]);
        }
    };
    timeout(PATIENCE, wait).await.expect("an answer in time");
    all
}

pub(crate) fn write_file(directory: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, content).expect("a file");
    path
}
