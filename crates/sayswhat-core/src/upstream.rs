//! Connections to the real servers.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_platform_verifier::Verifier;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::authority::{common_name, day};
use crate::traffic::Tls;

const PATIENCE: Duration = Duration::from_secs(20);
/// How long one address gets before the next one is tried next to it.
const HEAD_START: Duration = Duration::from_millis(250);

/// A connection of any kind.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    /// Where to connect, when the client asked for another place than the name it wants there.
    pub via: Option<String>,
}

impl Target {
    pub fn scheme(&self) -> &'static str {
        if self.secure { "https" } else { "http" }
    }

    /// The host as it goes in a `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if crate::traffic::default_port(self.scheme()) == Some(self.port) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(out, "[{}]:{}", self.host, self.port)
        } else {
            write!(out, "{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum ConnectError {
    #[error("{0} has no address: {1}")]
    Resolve(String, String),
    #[error("could not connect to {0}: {1}")]
    Connect(String, String),
    #[error("{0} did not answer within 20 seconds")]
    Slow(String),
    #[error("the certificate of {0} is not valid: {1}")]
    Certificate(String, String),
    #[error("no encrypted connection with {0}: {1}")]
    Secure(String, String),
    #[error("{0} is this proxy itself")]
    Loop(String),
    #[error(
        "{0} is on this machine, and devices of the network cannot reach that through the proxy"
    )]
    Local(String),
}

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("{0}: {1}")]
    File(String, String),
    #[error("{0} holds no certificate")]
    Empty(String),
    #[error("the certificates of the system could not be read: {0}")]
    System(#[from] rustls::Error),
}

pub struct Connection {
    pub stream: Box<dyn Stream>,
    pub address: SocketAddr,
    pub tls: Option<Arc<Tls>>,
    /// The version of HTTP that the server chose.
    pub version: Option<Vec<u8>>,
    pub times: ConnectTimes,
}

/// How long each step took, in milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct ConnectTimes {
    pub resolve: f32,
    pub connect: f32,
    pub secure: Option<f32>,
}

/// Which addresses a connection may go to.
#[derive(Debug, Clone, Copy)]
pub struct Reach {
    /// The own listener, which would be a loop.
    pub own: SocketAddr,
    /// Whether the client is on this machine.
    pub near: bool,
}

/// Asks the system, and next to that knows the certificates that the user named.
#[derive(Debug)]
struct Check {
    system: Verifier,
    named: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for Check {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self
            .named
            .iter()
            .any(|named| named.as_ref() == end_entity.as_ref())
        {
            return Ok(ServerCertVerified::assertion());
        }
        self.system
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.system.supported_verify_schemes()
    }
}

/// Makes connections, and checks the certificates of the servers.
#[derive(Debug, Clone)]
pub struct Connector {
    config: ClientConfig,
}

/// Reads the certificates from a PEM file.
pub fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TrustError> {
    let name = path.display().to_string();
    let found: Result<Vec<_>, _> = CertificateDer::pem_file_iter(path)
        .map_err(|error| TrustError::File(name.clone(), error.to_string()))?
        .collect();
    let found = found.map_err(|error| TrustError::File(name.clone(), error.to_string()))?;
    if found.is_empty() {
        return Err(TrustError::Empty(name));
    }
    Ok(found)
}

impl Connector {
    /// Trusts what the system trusts, and `named` too.
    pub fn new(named: Vec<CertificateDer<'static>>) -> Result<Self, TrustError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let system = if named.is_empty() {
            Verifier::new(Arc::clone(&provider))?
        } else {
            Verifier::new_with_extra_roots(named.clone(), Arc::clone(&provider))?
        };
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Check { system, named }))
            .with_no_client_auth();
        Ok(Self { config })
    }

    pub async fn connect(
        &self,
        target: &Target,
        versions: &[Vec<u8>],
        reach: Reach,
    ) -> Result<Connection, ConnectError> {
        let name = target.to_string();
        timeout(PATIENCE, self.open(target, versions, reach))
            .await
            .unwrap_or(Err(ConnectError::Slow(name)))
    }

    async fn open(
        &self,
        target: &Target,
        versions: &[Vec<u8>],
        reach: Reach,
    ) -> Result<Connection, ConnectError> {
        let name = target.to_string();
        let place = target.via.as_deref().unwrap_or(&target.host);
        let clock = Instant::now();
        let addresses: Vec<SocketAddr> = tokio::net::lookup_host((place, target.port))
            .await
            .map_err(|error| ConnectError::Resolve(place.to_owned(), error.to_string()))?
            .collect();
        let resolve = milliseconds(clock);
        let clock = Instant::now();
        for address in &addresses {
            if is_own(*address, reach.own) {
                return Err(ConnectError::Loop(name));
            }
            if !reach.near && is_local(address.ip(), reach.own) {
                return Err(ConnectError::Local(name));
            }
        }
        let (socket, address) = race(addresses)
            .await
            .map_err(|error| ConnectError::Connect(name.clone(), error.to_string()))?;
        _ = socket.set_nodelay(true);
        let connect = milliseconds(clock);
        let clock = Instant::now();
        if !target.secure {
            return Ok(Connection {
                stream: Box::new(socket),
                address,
                tls: None,
                version: None,
                times: ConnectTimes {
                    resolve,
                    connect,
                    secure: None,
                },
            });
        }
        let server = ServerName::try_from(target.host.clone()).map_err(|_| {
            ConnectError::Secure(name.clone(), "this is not the name of a host".into())
        })?;
        let mut config = self.config.clone();
        config.alpn_protocols = versions.to_vec();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(server, socket)
            .await
            .map_err(|error| explain(name, &error))?;
        let session = stream.get_ref().1;
        let version = session.alpn_protocol().map(<[u8]>::to_vec);
        let tls = describe(session);
        Ok(Connection {
            stream: Box::new(stream),
            address,
            tls: Some(Arc::new(tls)),
            version,
            times: ConnectTimes {
                resolve,
                connect,
                secure: Some(milliseconds(clock)),
            },
        })
    }
}

fn milliseconds(since: Instant) -> f32 {
    since.elapsed().as_secs_f32() * 1000.0
}

fn explain(name: String, error: &io::Error) -> ConnectError {
    let inner = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match inner {
        Some(rustls::Error::InvalidCertificate(why)) => {
            let why = match why {
                CertificateError::UnknownIssuer => {
                    "nobody that this machine trusts made it".to_owned()
                }
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                    "it has expired".to_owned()
                }
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                    "it is not valid yet".to_owned()
                }
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. } => {
                    "it is for another host".to_owned()
                }
                other => other.to_string(),
            };
            ConnectError::Certificate(name, why)
        }
        Some(other) => ConnectError::Secure(name, other.to_string()),
        None => ConnectError::Secure(name, error.to_string()),
    }
}

fn describe(session: &rustls::ClientConnection) -> Tls {
    let version = match session.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "TLS",
    };
    let cipher = session
        .negotiated_cipher_suite()
        .and_then(|suite| suite.suite().as_str())
        .unwrap_or_default();
    let mut tls = Tls {
        version: version.into(),
        cipher: cipher.into(),
        subject: String::new(),
        issuer: String::new(),
        until: String::new(),
    };
    let leaf = session.peer_certificates().and_then(<[_]>::first);
    if let Some((_, leaf)) = leaf.and_then(|leaf| x509_parser::parse_x509_certificate(leaf).ok()) {
        tls.subject = common_name(leaf.subject());
        tls.issuer = common_name(leaf.issuer());
        tls.until = day(leaf.validity().not_after);
    }
    tls
}

fn is_own(address: SocketAddr, own: SocketAddr) -> bool {
    address.port() == own.port()
        && (address.ip().to_canonical() == own.ip().to_canonical()
            || (own.ip().is_loopback() || own.ip().is_unspecified())
                && address.ip().to_canonical().is_loopback())
}

/// Whether an address leads to this machine, or to a service that only this machine should reach.
fn is_local(address: IpAddr, own: SocketAddr) -> bool {
    let address = address.to_canonical();
    let link = match address {
        IpAddr::V4(four) => four.is_link_local(),
        IpAddr::V6(six) => six.is_unicast_link_local(),
    };
    address.is_loopback()
        || address.is_unspecified()
        || link
        || address == own.ip().to_canonical()
        || is_assigned(address)
}

/// Whether an address belongs to a network card of this machine: only then can a socket have it.
fn is_assigned(address: IpAddr) -> bool {
    std::net::UdpSocket::bind((address, 0)).is_ok()
}

/// Tries the addresses one after the other, each a moment after the last, and takes the first that
/// answers.
async fn race(addresses: Vec<SocketAddr>) -> io::Result<(TcpStream, SocketAddr)> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    let mut tries = JoinSet::new();
    let mut rest = addresses.into_iter();
    let mut next = rest.next();
    while next.is_some() || !tries.is_empty() {
        if let Some(address) = next.take() {
            tries.spawn(async move { (TcpStream::connect(address).await, address) });
            next = rest.next();
        }
        let waiting = next.is_some();
        tokio::select! {
            Some(result) = tries.join_next() => match result {
                Ok((Ok(socket), address)) => return Ok((socket, address)),
                Ok((Err(error), _)) => last = error,
                Err(error) => last = io::Error::other(error),
            },
            () = tokio::time::sleep(HEAD_START), if waiting => {}
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn knows_itself() {
        let own = at("127.0.0.1:8899");
        assert!(is_own(at("127.0.0.1:8899"), own));
        assert!(is_own(at("[::1]:8899"), own));
        assert!(is_own(at("[::ffff:127.0.0.1]:8899"), own));
        assert!(!is_own(at("127.0.0.1:80"), own));
        assert!(!is_own(at("192.0.2.1:8899"), own));
        assert!(is_own(at("192.0.2.1:8899"), at("192.0.2.1:8899")));
    }

    #[test]
    fn knows_what_is_on_this_machine() {
        let own = at("192.0.2.1:8899");
        for near in [
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "fe80::1",
            "192.0.2.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local(near.parse().unwrap(), own), "{near}");
        }
        for far in ["192.0.2.2", "10.0.0.1", "2001:db8::1"] {
            assert!(!is_local(far.parse().unwrap(), own), "{far}");
        }
    }

    #[test]
    fn knows_every_address_of_this_machine() {
        let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            return;
        };
        // Nothing is sent: the system only picks the address that it would send from.
        if socket.connect("192.0.2.1:9").is_err() {
            return;
        }
        let Ok(mine) = socket.local_addr() else {
            return;
        };
        let own = at("127.0.0.1:8899");
        assert!(is_local(mine.ip(), own), "{mine}");
    }

    #[tokio::test]
    async fn takes_the_address_that_answers() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        assert!(race(vec![closed]).await.is_err());
        assert!(race(Vec::new()).await.is_err());
        assert_eq!(race(vec![closed, open]).await.unwrap().1, open);
    }

    #[test]
    fn writes_the_host_as_a_header_wants_it() {
        let target = |secure, host: &str, port| {
            Target {
                secure,
                host: host.into(),
                port,
                via: None,
            }
            .authority()
        };
        assert_eq!(target(true, "a.test", 443), "a.test");
        assert_eq!(target(false, "a.test", 443), "a.test:443");
        assert_eq!(target(false, "::1", 80), "[::1]");
    }
}
