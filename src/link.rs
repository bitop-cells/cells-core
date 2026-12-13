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
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::Arc,
    time::Duration,
};

pub type Client = StreamOwned<ClientConnection, TcpStream>;
pub type Server = StreamOwned<ServerConnection, TcpStream>;
pub type ListenerConfig = Arc<ServerConfig>;
pub const MAX_FRAME: usize = 1024 * 1024;
const PROTOCOL: &[u8] = b"bitop-cells/1";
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
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(fs::read(dir.join("ca.der"))?))
        .map_err(other)?;
    Ok(roots)
}
fn leaf(dir: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    Ok(vec![CertificateDer::from(fs::read(dir.join("cert.der"))?)])
}
fn key(dir: &Path) -> io::Result<PrivateKeyDer<'static>> {
    Ok(PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der"))?).into())
}
fn configure(sock: &TcpStream, secs: u64) -> io::Result<()> {
    sock.set_nodelay(true)?;
    sock.set_write_timeout(Some(Duration::from_secs(8)))?;
    sock.set_read_timeout(Some(Duration::from_secs(secs)))
}
fn verify(c: &rustls::CommonState) -> io::Result<()> {
    if c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || c.alpn_protocol() != Some(PROTOCOL)
        || c.negotiated_key_exchange_group().map(|g| g.name()) != Some(GROUP)
    {
        return Err(other("unexpected transport negotiation"));
    }
    Ok(())
}
pub fn connect(dir: &Path) -> io::Result<Client> {
    let addr: SocketAddr = fs::read_to_string(dir.join("endpoint"))?
        .trim()
        .parse()
        .map_err(other)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_root_certificates(ca(dir)?)
        .with_client_auth_cert(leaf(dir)?, key(dir)?)
        .map_err(other)?;
    config.alpn_protocols = vec![PROTOCOL.into()];
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::try_from("controller.cells.internal").map_err(other)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(other)?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    configure(&sock, 8)?;
    conn.complete_io(&mut sock)?;
    verify(&conn)?;
    if conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref())
        != Some(fs::read(dir.join("server.der"))?.as_slice())
    {
        return Err(other("unrecognized controller certificate"));
    }
    configure(&sock, 110)?;
    Ok(StreamOwned::new(conn, sock))
}
pub fn server(dir: &Path) -> io::Result<ListenerConfig> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(ca(dir)?), provider())
        .build()
        .map_err(other)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(leaf(dir)?, key(dir)?)
        .map_err(other)?;
    config.alpn_protocols = vec![PROTOCOL.into()];
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}
pub fn accept(config: ListenerConfig, mut socket: TcpStream) -> io::Result<(Server, Vec<u8>)> {
    configure(&socket, 6)?;
    let mut conn = ServerConnection::new(config).map_err(other)?;
    conn.complete_io(&mut socket)?;
    verify(&conn)?;
    let peer = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| other("missing client identity"))?
        .as_ref()
        .to_vec();
    Ok((StreamOwned::new(conn, socket), peer))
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
}
