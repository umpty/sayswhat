//! The proxy: listens, finds out what a client speaks, and hands it to the right reader.

mod hold;
mod http1;
mod http2;
mod pages;
mod repeat;
mod wire;

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::server::Acceptor;
use serde::Serialize;
use tokio::io::{AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;

pub use hold::{Edited, Holds, Release};
pub use pages::proxy_file;
pub use repeat::{Repeat, RepeatError};

use crate::authority::Authority;
use crate::head::Head;
use crate::rules::{Rules, split_port};
use crate::traffic::{Kind, Limits, Source, Start, State, Traffic, Version};
use crate::upstream::{ConnectError, Connection, Connector, Reach, Target, TrustError};
use wire::{Prefixed, Wire};

const CONNECTIONS: usize = 4000;
/// Connections at the same time from devices that nobody let in.
const STRANGERS: usize = 16;
const STRANGER_PATIENCE: Duration = Duration::from_secs(5);
/// Devices that are remembered as having asked.
const ASKED: usize = 32;
const GREETING: Duration = Duration::from_millis(500);
/// A connection that ends sooner without a request was ended because of the certificate.
const DISTRUST: Duration = Duration::from_secs(2);
const HANDSHAKE: Duration = Duration::from_secs(20);
const H2: &[u8] = b"h2";
const H1: &[u8] = b"http/1.1";

#[derive(Debug, Clone)]
pub struct Options {
    /// Where files without a name are kept while it runs.
    pub storage: PathBuf,
    pub limits: Limits,
    pub scope: Scope,
    /// Certificates of servers to trust next to those of the system.
    pub trust: Vec<CertificateDer<'static>>,
}

/// Which hosts are looked into. `*` stands for anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scope {
    /// When there is one, only these.
    pub only: Vec<String>,
    pub skip: Vec<String>,
}

impl Scope {
    pub fn includes(&self, host: &str) -> bool {
        let is = |pattern: &String| crate::rules::is_like(pattern, host);
        (self.only.is_empty() || self.only.iter().any(is)) && !self.skip.iter().any(is)
    }
}

/// A device of the network that wants to use the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    pub address: IpAddr,
    pub allowed: bool,
}

/// Who may use the proxy. This machine always may, and nobody else until allowed.
#[derive(Debug, Default)]
struct Access(Mutex<BTreeMap<IpAddr, bool>>);

impl Access {
    fn check(&self, address: IpAddr) -> bool {
        if address.is_loopback() {
            return true;
        }
        let mut devices = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(allowed) = devices.get(&address) {
            return *allowed;
        }
        if devices.values().filter(|allowed| !**allowed).count() < ASKED {
            devices.insert(address, false);
        }
        false
    }

    fn set(&self, address: IpAddr, allowed: bool) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(address.to_canonical(), allowed);
    }

    fn list(&self) -> Vec<Device> {
        let devices = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let device = |(address, allowed): (&IpAddr, &bool)| Device {
            address: *address,
            allowed: *allowed,
        };
        devices.iter().map(device).collect()
    }
}

#[derive(Debug)]
struct Shared {
    authority: RwLock<Arc<Authority>>,
    connector: RwLock<Connector>,
    rules: watch::Sender<Arc<Rules>>,
    scope: RwLock<Arc<Scope>>,
    traffic: Arc<Traffic>,
    holds: Holds,
    access: Access,
    places: Arc<Semaphore>,
    strangers: Arc<Semaphore>,
}

fn read<T: Clone>(lock: &RwLock<T>) -> T {
    lock.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// What is known of the client of one connection.
#[derive(Debug, Clone)]
struct Client {
    shared: Arc<Shared>,
    source: Source,
    address: Option<IpAddr>,
    reach: Reach,
    /// Told the number of the first exchange, for a request that is sent again.
    began: Arc<Mutex<Option<oneshot::Sender<u64>>>>,
}

impl Client {
    fn begin(
        &self,
        kind: Kind,
        method: &str,
        target: &Target,
        path: &str,
        version: Version,
    ) -> u64 {
        let id = self.shared.traffic.begin(Start {
            client: self.address,
            source: self.source,
            kind,
            method: method.into(),
            scheme: target.scheme(),
            host: target.host.clone(),
            port: target.port,
            path: path.into(),
            version,
        });
        if let Some(began) = self
            .began
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            _ = began.send(id);
        }
        id
    }

    fn rules(&self) -> Arc<Rules> {
        self.shared.rules.borrow().clone()
    }

    async fn connect(
        &self,
        target: &Target,
        versions: &[Vec<u8>],
    ) -> Result<Connection, ConnectError> {
        let connector = read(&self.shared.connector);
        connector.connect(target, versions, self.reach).await
    }

    fn fail(&self, id: u64, why: impl Into<String>) {
        let why = why.into();
        self.shared
            .traffic
            .update(id, |row| row.finish(State::Failed(why)));
    }
}

/// A running proxy. It stops when this is dropped.
#[derive(Debug)]
pub struct Engine {
    shared: Arc<Shared>,
    address: SocketAddr,
    main: JoinHandle<()>,
    network: Mutex<Option<(SocketAddr, JoinHandle<()>)>>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.main.abort();
        self.leave_network();
    }
}

impl Engine {
    /// Listens on this machine only.
    pub async fn start(
        port: u16,
        authority: Authority,
        options: Options,
    ) -> Result<Self, StartError> {
        let listen = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|error| StartError::Listen(listen, error))?;
        let address = listener
            .local_addr()
            .map_err(|error| StartError::Listen(listen, error))?;
        let shared = Arc::new(Shared {
            authority: RwLock::new(Arc::new(authority)),
            connector: RwLock::new(Connector::new(options.trust)?),
            rules: watch::Sender::new(Arc::default()),
            scope: RwLock::new(Arc::new(options.scope)),
            traffic: Arc::new(Traffic::new(options.storage, options.limits)),
            holds: Holds::default(),
            access: Access::default(),
            places: Arc::new(Semaphore::new(CONNECTIONS)),
            strangers: Arc::new(Semaphore::new(STRANGERS)),
        });
        let main = tokio::spawn(accept(listener, Arc::clone(&shared)));
        Ok(Self {
            shared,
            address,
            main,
            network: Mutex::new(None),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn traffic(&self) -> &Arc<Traffic> {
        &self.shared.traffic
    }

    pub fn holds(&self) -> &Holds {
        &self.shared.holds
    }

    pub fn authority(&self) -> Arc<Authority> {
        read(&self.shared.authority)
    }

    pub fn set_authority(&self, authority: Authority) {
        *self
            .shared
            .authority
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(authority);
    }

    pub fn rules(&self) -> Arc<Rules> {
        self.shared.rules.borrow().clone()
    }

    pub fn set_rules(&self, rules: Rules) {
        self.shared.rules.send_replace(Arc::new(rules));
    }

    pub fn scope(&self) -> Arc<Scope> {
        read(&self.shared.scope)
    }

    pub fn set_scope(&self, scope: Scope) {
        *self
            .shared
            .scope
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(scope);
    }

    pub fn set_trust(&self, trust: Vec<CertificateDer<'static>>) -> Result<(), TrustError> {
        *self
            .shared
            .connector
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Connector::new(trust)?;
        Ok(())
    }

    /// Listens on one more address, for devices of the network. Each has to be allowed.
    pub async fn join_network(&self, address: IpAddr) -> Result<SocketAddr, StartError> {
        self.leave_network();
        let listen = SocketAddr::new(address, self.address.port());
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            return Err(StartError::Network(address));
        }
        let failed = |error| StartError::Listen(listen, error);
        let listener = TcpListener::bind(listen).await.map_err(failed)?;
        let address = listener.local_addr().map_err(failed)?;
        let task = tokio::spawn(accept(listener, Arc::clone(&self.shared)));
        *self.network.lock().unwrap_or_else(PoisonError::into_inner) = Some((address, task));
        Ok(address)
    }

    /// Stops listening on the network and forgets every device.
    pub fn leave_network(&self) {
        if let Some((_, task)) = self
            .network
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
        self.shared
            .access
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub fn network(&self) -> Option<SocketAddr> {
        let network = self.network.lock().unwrap_or_else(PoisonError::into_inner);
        network.as_ref().map(|(address, _)| *address)
    }

    pub fn devices(&self) -> Vec<Device> {
        self.shared.access.list()
    }

    pub fn allow(&self, address: IpAddr, allowed: bool) {
        self.shared.access.set(address, allowed);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("could not listen on {0}: {1}")]
    Listen(SocketAddr, io::Error),
    #[error("{0} is not the address of this machine in a network")]
    Network(IpAddr),
    #[error("{0}")]
    Trust(#[from] TrustError),
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (socket, peer) = tokio::select! {
            accepted = listener.accept() => if let Ok(accepted) = accepted { accepted } else {
                // Out of open files, most likely. Waiting gives running requests time to end.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            },
            Some(_) = connections.join_next() => continue,
        };
        let address = peer.ip().to_canonical();
        let known = shared.access.check(address);
        let places = if known {
            &shared.places
        } else {
            &shared.strangers
        };
        let Ok(place) = Arc::clone(places).try_acquire_owned() else {
            continue;
        };
        let Ok(own) = socket.local_addr() else {
            continue;
        };
        let client = Client {
            shared: Arc::clone(&shared),
            source: Source::Client,
            address: Some(address),
            reach: Reach {
                own,
                near: address.is_loopback(),
            },
            began: Arc::default(),
        };
        connections.spawn(async move {
            if known {
                serve(client, socket).await;
            } else {
                _ = tokio::time::timeout(STRANGER_PATIENCE, turn_away(client, socket)).await;
            }
            drop(place);
        });
    }
}

async fn serve(client: Client, socket: TcpStream) {
    _ = socket.set_nodelay(true);
    let mut wire = Wire::new(Box::new(socket));
    let head = match wire::read_head(&mut wire.stream, &mut wire.buffer).await {
        Ok(Some(head)) => head,
        Ok(None) => return,
        Err(error) => {
            http1::refuse(&mut wire, 400, &error.to_string()).await;
            wire.close().await;
            return;
        }
    };
    if head.first.starts_with(b"CONNECT ") {
        tunnel(client, wire, &head).await;
    } else {
        http1::serve_open(client, wire, head).await;
    }
}

/// A device that nobody let in gets the certificate and nothing else.
async fn turn_away(client: Client, socket: TcpStream) {
    let mut wire = Wire::new(Box::new(socket));
    if let Ok(Some(head)) = wire::read_head(&mut wire.stream, &mut wire.buffer).await {
        if !http1::serve_own(&client, &mut wire, &head).await {
            http1::refuse(&mut wire, 403, "this device has not been allowed").await;
        }
        wire.close().await;
    }
}

enum Spoken {
    Tls,
    Http1,
    Http2,
    Other,
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n";

fn spoken(first: &[u8]) -> Option<Spoken> {
    match first {
        [] => None,
        [0x16, ..] => Some(Spoken::Tls),
        _ if first.starts_with(PREFACE) => Some(Spoken::Http2),
        _ if PREFACE.starts_with(first) => None,
        _ => {
            // Every method is a word in capitals, with a space after it.
            let word = first
                .iter()
                .take_while(|byte| byte.is_ascii_uppercase() || **byte == b'-')
                .count();
            match first.get(word) {
                Some(b' ') if word > 0 => Some(Spoken::Http1),
                None if word < 24 => None,
                _ => Some(Spoken::Other),
            }
        }
    }
}

/// Handles `CONNECT`: answers first, because what the client says next tells what this is.
async fn tunnel(client: Client, mut wire: Wire, head: &Head) {
    let target = crate::head::request_line(&head.first)
        .ok()
        .and_then(|(_, target, _)| split_port(target, 443));
    let Some((host, port)) = target else {
        http1::refuse(
            &mut wire,
            400,
            "the request to connect names no host and port",
        )
        .await;
        return wire.close().await;
    };
    let mut target = Target {
        secure: true,
        host,
        port,
        via: None,
    };
    let answer = b"HTTP/1.1 200 Connection established\r\n\r\n";
    if wire.stream.write_all(answer).await.is_err() || wire.stream.flush().await.is_err() {
        return;
    }
    if !read(&client.shared.scope).includes(&target.host) {
        return pass_through(client, wire, target, None).await;
    }
    let first = tokio::time::timeout(GREETING, async {
        loop {
            if let Some(spoken) = spoken(&wire.buffer) {
                return Some(spoken);
            }
            if wire.fill().await.unwrap_or(0) == 0 {
                return None;
            }
        }
    });
    match first.await {
        Ok(None) => {}
        Ok(Some(Spoken::Tls)) => secure(client, wire, target).await,
        Ok(Some(Spoken::Http1)) => {
            target.secure = false;
            _ = http1::serve_fixed(client, wire, target, None).await;
        }
        Ok(Some(Spoken::Http2)) => {
            target.secure = false;
            let stream = Box::new(Prefixed {
                first: wire.buffer,
                stream: wire.stream,
            });
            _ = http2::serve(client, stream, target, None).await;
        }
        Ok(Some(Spoken::Other)) => pass_through(client, wire, target, None).await,
        Err(_) => wait_for_either(client, wire, target).await,
    }
}

/// The client is silent. Either it is slow, or the server speaks first and this is not HTTP.
async fn wait_for_either(client: Client, mut wire: Wire, mut target: Target) {
    target.secure = false;
    let connection = match client.connect(&target, &[]).await {
        Ok(connection) => connection,
        Err(error) => {
            let id = client.begin(Kind::Tunnel, "CONNECT", &target, "", Version::Http11);
            return client.fail(id, error.to_string());
        }
    };
    let mut server = Wire::new(connection.stream);
    let client_first = tokio::select! {
        read = wire.fill() => read.unwrap_or(0) > 0,
        _ = server.fill() => false,
    };
    if client_first && wire.buffer[0] == 0x16 {
        target.secure = true;
        return secure(client, wire, target).await;
    }
    if client_first && matches!(spoken(&wire.buffer), Some(Spoken::Http1)) {
        _ = http1::serve_fixed(client, wire, target, None).await;
        return;
    }
    pass_through(client, wire, target, Some(server)).await;
}

/// Passes on what is not looked into, and counts it.
async fn pass_through(client: Client, mut wire: Wire, mut target: Target, server: Option<Wire>) {
    target.secure = false;
    let id = client.begin(Kind::Tunnel, "CONNECT", &target, "", Version::Http11);
    let mut server = match server {
        Some(server) => server,
        None => match client.connect(&target, &[]).await {
            Ok(connection) => {
                client.shared.traffic.update(id, |row| {
                    row.server = Some(connection.address);
                    row.times.resolve = Some(connection.times.resolve);
                    row.times.connect = Some(connection.times.connect);
                });
                Wire::new(connection.stream)
            }
            Err(error) => return client.fail(id, error.to_string()),
        },
    };
    let early = (wire.buffer.len() as u64, server.buffer.len() as u64);
    let passed = async {
        server.stream.write_all(&wire.buffer).await?;
        wire.stream.write_all(&server.buffer).await?;
        copy_bidirectional_with_sizes(&mut wire.stream, &mut server.stream, 32 * 1024, 32 * 1024)
            .await
    };
    let result = passed.await;
    client.shared.traffic.update(id, |row| match result {
        Ok((up, down)) => {
            row.request.body.length = early.0 + up;
            row.answer.body.length = early.1 + down;
            row.finish(State::Done);
        }
        Err(error) => row.finish(State::Failed(error.to_string())),
    });
}

/// Ends the encryption of the client here, and starts one with the server.
async fn secure(client: Client, wire: Wire, mut target: Target) {
    target.secure = true;
    let refused = |target: &Target, why: String| {
        let id = client.begin(Kind::Tunnel, "CONNECT", target, "", Version::Http11);
        client.fail(id, why);
    };
    let stream = Prefixed {
        first: wire.buffer,
        stream: wire.stream,
    };
    let greeting = tokio::time::timeout(
        HANDSHAKE,
        LazyConfigAcceptor::new(Acceptor::default(), stream),
    );
    let start = match greeting.await {
        Ok(Ok(start)) => start,
        Ok(Err(error)) => {
            return refused(
                &target,
                format!("the program did not greet as TLS does: {error}"),
            );
        }
        Err(_) => return refused(&target, "the program did not finish its greeting".into()),
    };
    let hello = start.client_hello();
    if let Some(name) = hello.server_name()
        && !name.eq_ignore_ascii_case(&target.host)
    {
        target.via = Some(std::mem::replace(
            &mut target.host,
            name.to_ascii_lowercase(),
        ));
    }
    let offered: Vec<Vec<u8>> = hello
        .alpn()
        .into_iter()
        .flatten()
        .filter(|version| matches!(*version, H1 | H2))
        .map(<[u8]>::to_vec)
        .collect();
    let old = offered.is_empty() || offered.iter().any(|version| version == H1);
    // A rule may answer for this server or send its requests elsewhere. HTTP/1 is what every other
    // server speaks, so the client is asked to speak that when it can.
    let replaced = client.rules().may_replace(&target);
    let (connection, versions) = if replaced {
        let version = if old { H1 } else { H2 };
        (None, vec![version.to_vec()])
    } else {
        match client.connect(&target, &offered).await {
            Ok(connection) => {
                let versions: Vec<Vec<u8>> = connection.version.clone().into_iter().collect();
                (Some(Ok(connection)), versions)
            }
            Err(error) => {
                let version = if old { H1 } else { H2 };
                (Some(Err(error)), vec![version.to_vec()])
            }
        }
    };
    let versions = if offered.is_empty() {
        Vec::new()
    } else {
        versions
    };
    let is_new = versions.first().is_some_and(|version| version == H2);
    let authority = read(&client.shared.authority);
    let config = match authority.server_config(&target.host, &versions) {
        Ok(config) => config,
        Err(error) => return refused(&target, error.to_string()),
    };
    let stream = match tokio::time::timeout(HANDSHAKE, start.into_stream(config)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return refused(&target, distrust(&error)),
        Err(_) => return refused(&target, "the program did not finish its greeting".into()),
    };
    let link = connection.map(|connection| connection.map_err(|error| error.to_string()));
    let clock = Instant::now();
    let (asked, name) = (client.clone(), target.clone());
    let any = if is_new {
        http2::serve(client, Box::new(stream), target, link).await
    } else {
        http1::serve_fixed(client, Wire::new(Box::new(stream)), target, link).await
    };
    if !any && clock.elapsed() < DISTRUST {
        // Some look at the certificate only now, and say nothing when they do not like it.
        let id = asked.begin(Kind::Tunnel, "CONNECT", &name, "", Version::Http11);
        asked.fail(
            id,
            "the program ended the connection when it saw the certificate of sayswhat",
        );
    }
}

fn distrust(error: &io::Error) -> String {
    use rustls::AlertDescription::{
        BadCertificate, CertificateExpired, CertificateUnknown, UnknownCA,
    };
    let alert = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match alert {
        Some(rustls::Error::AlertReceived(
            UnknownCA | BadCertificate | CertificateUnknown | CertificateExpired,
        )) => "the program does not trust the certificate of sayswhat".into(),
        _ if error.kind() == io::ErrorKind::UnexpectedEof
            || error.kind() == io::ErrorKind::ConnectionReset =>
        {
            "the program ended the connection when it saw the certificate of sayswhat".into()
        }
        _ => format!("no encrypted connection with the program: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_machine_is_known_by_itself() {
        let access = Access::default();
        assert!(access.check("127.0.0.1".parse().unwrap()));
        assert!(access.check("::1".parse().unwrap()));
        for last in 0..100 {
            assert!(!access.check(IpAddr::from([10, 0, 0, last])));
        }
        assert_eq!(access.list().len(), ASKED);
        access.set("10.0.0.99".parse().unwrap(), true);
        assert!(access.check("10.0.0.99".parse().unwrap()));
        access.set("10.0.0.99".parse().unwrap(), false);
        assert!(!access.check("10.0.0.99".parse().unwrap()));
    }

    #[test]
    fn hears_what_is_spoken() {
        assert!(matches!(spoken(b"\x16\x03\x01"), Some(Spoken::Tls)));
        assert!(spoken(b"").is_none());
        assert!(spoken(b"PRI").is_none());
        assert!(matches!(
            spoken(b"PRI * HTTP/2.0\r\n\r\nSM"),
            Some(Spoken::Http2)
        ));
        assert!(matches!(
            spoken(b"PROPFIND / HTTP/1.1"),
            Some(Spoken::Http1)
        ));
        assert!(matches!(
            spoken(b"GET /lower HTTP/1.1"),
            Some(Spoken::Http1)
        ));
        assert!(spoken(b"GE").is_none());
        assert!(matches!(spoken(b"SSH-2.0-x"), Some(Spoken::Other)));
        assert!(matches!(spoken(b"\x00\x01"), Some(Spoken::Other)));
    }

    #[test]
    fn looks_only_where_it_should() {
        let scope = |only: &[&str], skip: &[&str]| Scope {
            only: only.iter().map(ToString::to_string).collect(),
            skip: skip.iter().map(ToString::to_string).collect(),
        };
        assert!(scope(&[], &[]).includes("a.test"));
        assert!(!scope(&["*.b.test"], &[]).includes("a.test"));
        assert!(scope(&["*.A.test"], &[]).includes("x.a.test"));
        assert!(!scope(&["*"], &["a.test"]).includes("a.test"));
    }
}
