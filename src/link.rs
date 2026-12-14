//! Bitop Cells transport v1. A dedicated CA, mandatory peer authentication,
//! full TLS 1.3 handshake and a single allowed hybrid key agreement.
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::Path,
    sync::Arc,
    time::Duration,
};

pub type Client = StreamOwned<ClientConnection, TcpStream>;
pub type Server = StreamOwned<ServerConnection, TcpStream>;
pub type ListenerConfig = Arc<ServerConfig>;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const PROTOCOL: &[u8] = b"bitop-cells/1";
pub const DATA_PROTOCOL: &[u8] = b"bitop-cells-data/1";
const GROUP: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;

fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}
fn other(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}
fn ca(dir: &Path) -> io::Result<RootCertStore> {
    trust_store(&fs::read(dir.join("ca.der"))?)
}
fn trust_store(der: &[u8]) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der)).map_err(other)?;
    Ok(roots)
}
/// Operator-installed public leaf schedules. No issuer secret on either endpoint.
/// The TLS library still checks CA, usage, signature and validity on every connection.
type Schedule = std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>>;
fn schedule(dir: &Path) -> io::Result<Schedule> {
    let path = dir.join("rotation.json");
    if !path.try_exists()? {
        return Ok(Default::default());
    }
    let data: Schedule = serde_json::from_slice(&fs::read(path)?)?;
    if data.values().any(|entries| {
        entries.is_empty()
            || entries.len() > 16
            || entries.windows(2).any(|w| w[0].0 >= w[1].0)
            || entries
                .iter()
                .any(|(_, der)| der.is_empty() || der.len() > 4096)
    }) {
        return Err(other("invalid certificate schedule"));
    }
    Ok(data)
}
fn epoch() -> io::Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(other)?
        .as_secs())
}
fn active(entries: &[(u64, Vec<u8>)], now: u64) -> Option<&[u8]> {
    entries
        .iter()
        .rev()
        .find(|(at, _)| *at <= now)
        .map(|(_, der)| der.as_slice())
}
pub fn pinned(dir: &Path, name: &str, initial: &[u8], cert: &[u8]) -> io::Result<bool> {
    Ok(PinSet::load(dir)?.matches(name, initial, cert))
}

/// Snapshot the public calendar once per handshake, even for a large roster.
pub struct PinSet {
    data: Schedule,
    now: u64,
}
impl PinSet {
    pub fn load(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            data: schedule(dir)?,
            now: epoch()?,
        })
    }
    pub fn matches(&self, name: &str, initial: &[u8], cert: &[u8]) -> bool {
        let Some(entries) = self.data.get(name) else {
            return cert == initial;
        };
        let index = entries.partition_point(|(at, _)| *at <= self.now);
        if index == 0 {
            return cert == initial;
        }
        let (at, current) = &entries[index - 1];
        let previous = if index == 1 {
            initial
        } else {
            &entries[index - 2].1
        };
        cert == current || (self.now - at < 3600 && cert == previous)
    }
}
#[cfg(feature = "api-client")]
pub(crate) fn scheduled_client_leaf(dir: &Path) -> io::Result<Vec<u8>> {
    let now = epoch()?;
    let calendar = schedule(dir)?;
    let entries = calendar
        .get("cert")
        .ok_or_else(|| other("missing client schedule"))?;
    active(entries, now)
        .map(|v| Ok(v.to_vec()))
        .unwrap_or_else(|| fs::read(dir.join("cert.der")))
}
fn leaf(dir: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let now = epoch()?;
    let selected = schedule(dir)?
        .get("cert")
        .and_then(|v| active(v, now))
        .map(Vec::from);
    Ok(vec![CertificateDer::from(match selected {
        Some(v) => v,
        None => fs::read(dir.join("cert.der"))?,
    })])
}
fn key(dir: &Path) -> io::Result<PrivateKeyDer<'static>> {
    Ok(PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der"))?).into())
}
fn configure(sock: &TcpStream, secs: u64) -> io::Result<()> {
    sock.set_nodelay(true)?;
    sock.set_write_timeout(Some(Duration::from_secs(8)))?;
    sock.set_read_timeout(Some(Duration::from_secs(secs)))
}
fn verify(c: &rustls::CommonState, protocol: &[u8]) -> io::Result<()> {
    if c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || c.alpn_protocol() != Some(protocol)
        || c.negotiated_key_exchange_group().map(|g| g.name()) != Some(GROUP)
    {
        return Err(other("unexpected transport negotiation"));
    }
    Ok(())
}
fn has_only_protocol(alpn_protocols: &[Vec<u8>], protocol: &[u8]) -> bool {
    matches!(alpn_protocols, [only] if only.as_slice() == protocol)
}
fn client_config(dir: &Path, protocol: &[u8]) -> io::Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_root_certificates(ca(dir)?)
        .with_client_auth_cert(leaf(dir)?, key(dir)?)
        .map_err(other)?;
    config.alpn_protocols = vec![protocol.into()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}
fn connect_with(dir: &Path, protocol: &[u8]) -> io::Result<Client> {
    let endpoint = fs::read_to_string(dir.join("endpoint"))?;
    let addresses = endpoint.trim().to_socket_addrs()?.take(4);
    let name = ServerName::try_from("controller.cells.internal").map_err(other)?;
    let mut conn = ClientConnection::new(client_config(dir, protocol)?, name).map_err(other)?;
    let mut sock = addresses
        .filter_map(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok())
        .next()
        .ok_or_else(|| other("endpoint unavailable"))?;
    configure(&sock, 8)?;
    conn.complete_io(&mut sock)?;
    verify(&conn, protocol)?;
    let peer = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| other("missing server certificate"))?;
    if !pinned(
        dir,
        "server",
        &fs::read(dir.join("server.der"))?,
        peer.as_ref(),
    )? {
        return Err(other("unrecognized controller certificate"));
    }
    configure(&sock, 110)?;
    Ok(StreamOwned::new(conn, sock))
}
pub fn connect(dir: &Path) -> io::Result<Client> {
    connect_with(dir, PROTOCOL)
}
pub fn data_connect(dir: &Path) -> io::Result<Client> {
    connect_with(dir, DATA_PROTOCOL)
}
#[derive(PartialEq)]
struct ServerIdentity {
    ca: Vec<u8>,
    leaf: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}
impl ServerIdentity {
    fn load(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            ca: fs::read(dir.join("ca.der"))?,
            leaf: leaf(dir)?,
            key: key(dir)?,
        })
    }
    fn config(&self, protocol: &[u8]) -> io::Result<ListenerConfig> {
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(trust_store(&self.ca)?),
            provider(),
        )
        .build()
        .map_err(other)?;
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(other)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.leaf.clone(), self.key.clone_key())
            .map_err(other)?;
        config.alpn_protocols = vec![protocol.into()];
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }
}

/// Cache the HTTPS verifier and parsed signing identity only while every input
/// matches. Check the activation calendar and key on each new connection.
#[derive(Default)]
pub struct HttpsListener(Option<(ServerIdentity, ListenerConfig)>);
impl HttpsListener {
    pub fn config(&mut self, dir: &Path) -> io::Result<ListenerConfig> {
        let identity = ServerIdentity::load(dir)?;
        if let Some((previous, config)) = &self.0
            && previous == &identity
        {
            return Ok(config.clone());
        }
        let config = identity.config(b"http/1.1")?;
        self.0 = Some((identity, config.clone()));
        Ok(config)
    }
}
fn server_with(dir: &Path, protocol: &[u8]) -> io::Result<ListenerConfig> {
    ServerIdentity::load(dir)?.config(protocol)
}
pub fn server(dir: &Path) -> io::Result<ListenerConfig> {
    server_with(dir, PROTOCOL)
}
pub fn data_server(dir: &Path) -> io::Result<ListenerConfig> {
    server_with(dir, DATA_PROTOCOL)
}
/// A worker gateway may opt into the data protocol on the existing
/// port. Operator, HTTPS and ordinary link listeners stay single-purpose.
pub fn gateway_server(dir: &Path) -> io::Result<ListenerConfig> {
    let mut cfg = server(dir)?;
    Arc::get_mut(&mut cfg)
        .ok_or_else(|| other("shared listener config"))?
        .alpn_protocols
        .push(DATA_PROTOCOL.into());
    Ok(cfg)
}
pub fn gateway_accept(config: ListenerConfig, socket: TcpStream) -> io::Result<(Server, Vec<u8>)> {
    if !matches!(config.alpn_protocols.as_slice(), [a,b] if a==PROTOCOL && b==DATA_PROTOCOL) {
        return Err(other("unexpected gateway protocols"));
    }
    handshake(config, socket, None)
}
fn accept_with(
    config: ListenerConfig,
    socket: TcpStream,
    protocol: &[u8],
) -> io::Result<(Server, Vec<u8>)> {
    if !has_only_protocol(&config.alpn_protocols, protocol) {
        return Err(other("unexpected listener protocol"));
    }
    handshake(config, socket, Some(protocol))
}
fn handshake(
    config: ListenerConfig,
    mut socket: TcpStream,
    expected: Option<&[u8]>,
) -> io::Result<(Server, Vec<u8>)> {
    configure(&socket, 6)?;
    let mut conn = ServerConnection::new(config).map_err(other)?;
    conn.complete_io(&mut socket)?;
    let protocol = match expected {
        Some(only) => only,
        None if conn.alpn_protocol() == Some(DATA_PROTOCOL) => DATA_PROTOCOL,
        None => PROTOCOL,
    };
    verify(&conn, protocol)?;
    let peer = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| other("missing client identity"))?
        .as_ref()
        .to_vec();
    Ok((StreamOwned::new(conn, socket), peer))
}
pub fn accept(config: ListenerConfig, socket: TcpStream) -> io::Result<(Server, Vec<u8>)> {
    accept_with(config, socket, PROTOCOL)
}
pub fn data_accept(config: ListenerConfig, socket: TcpStream) -> io::Result<(Server, Vec<u8>)> {
    accept_with(config, socket, DATA_PROTOCOL)
}
pub fn send<T: Serialize>(stream: &mut impl Write, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(other("oversized frame"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}
pub fn read<T: DeserializeOwned>(stream: &mut impl Read, max: usize) -> io::Result<T> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > max.min(MAX_FRAME) {
        return Err(other("bad frame size"));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pin_snapshot_uses_only_the_active_leaf_and_bounded_predecessor() {
        let mut pins = PinSet {
            data: Schedule::from([("alice".into(), vec![(100, vec![1]), (4000, vec![2])])]),
            now: 99,
        };
        assert!(pins.matches("alice", &[0], &[0]));
        assert!(!pins.matches("alice", &[0], &[1]));
        pins.now = 4000;
        assert!(pins.matches("alice", &[0], &[2]));
        assert!(pins.matches("alice", &[0], &[1]));
        assert!(!pins.matches("alice", &[0], &[0]));
        pins.now += 3600;
        assert!(!pins.matches("alice", &[0], &[1]));
    }
    #[test]
    fn rotation_activates_only_when_due() {
        let entries = vec![(10, vec![1]), (20, vec![2])];
        assert_eq!(active(&entries, 9), None);
        assert_eq!(active(&entries, 10), Some(&[1][..]));
        assert_eq!(active(&entries, 20), Some(&[2][..]));
    }
    #[test]
    fn no_classical_fallback() {
        let p = provider();
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), GROUP);
    }
    #[test]
    fn rejects_truncation_and_oversize() {
        for frame in [&[0, 0, 0, 0][..], &[255, 255, 255, 255], &[0, 0, 0, 2, 48]] {
            assert!(read::<usize>(&mut &frame[..], 12).is_err());
        }
        let mut bytes = Vec::new();
        send(&mut bytes, &vec!["hosts"]).unwrap();
        assert_eq!(
            read::<Vec<String>>(&mut &bytes[..], 100).unwrap(),
            ["hosts"]
        );
    }
    #[derive(Debug)]
    struct NoCert;
    impl rustls::server::ResolvesServerCert for NoCert {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }
    fn listener_with_alpns(alpns: &[&[u8]]) -> ListenerConfig {
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCert));
        config.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }
    #[test]
    fn control_and_data_protocols_are_separate_and_unmixed() {
        assert_eq!(PROTOCOL, b"bitop-cells/1");
        assert_eq!(DATA_PROTOCOL, b"bitop-cells-data/1");
        assert_ne!(PROTOCOL, DATA_PROTOCOL);
        assert!(has_only_protocol(&[PROTOCOL.to_vec()], PROTOCOL));
        assert!(has_only_protocol(&[DATA_PROTOCOL.to_vec()], DATA_PROTOCOL));
        assert!(!has_only_protocol(&[DATA_PROTOCOL.to_vec()], PROTOCOL));
        assert!(!has_only_protocol(&[PROTOCOL.to_vec()], DATA_PROTOCOL));
        assert!(!has_only_protocol(
            &[PROTOCOL.to_vec(), DATA_PROTOCOL.to_vec()],
            PROTOCOL
        ));
        assert!(!has_only_protocol(
            &[PROTOCOL.to_vec(), DATA_PROTOCOL.to_vec()],
            DATA_PROTOCOL
        ));

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        for bad in [
            &[DATA_PROTOCOL][..],
            &[PROTOCOL, DATA_PROTOCOL],
            &[b"http/1.1"],
            &[],
        ] {
            let sock = TcpStream::connect(addr).unwrap();
            let err = accept(listener_with_alpns(bad), sock).unwrap_err();
            assert_eq!(err.to_string(), "unexpected listener protocol");
        }
        for bad in [
            &[PROTOCOL][..],
            &[PROTOCOL, DATA_PROTOCOL],
            &[b"http/1.1"],
            &[],
        ] {
            let sock = TcpStream::connect(addr).unwrap();
            let err = data_accept(listener_with_alpns(bad), sock).unwrap_err();
            assert_eq!(err.to_string(), "unexpected listener protocol");
        }
    }
}
