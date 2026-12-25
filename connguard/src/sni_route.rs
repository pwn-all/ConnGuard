//! Optional TLS passthrough for a second HTTPS service on this host.
//! ConnGuard keeps its original TCP stream for every other server name.

use std::{future::Future, io, path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use axum_server::accept::Accept;
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpStream, UnixStream},
    time::{sleep, timeout},
};

use crate::drops::{Capped, Counted};

#[derive(Clone)]
pub(crate) struct Route {
    hostname: Arc<str>,
    socket: Arc<PathBuf>,
}

impl Route {
    pub(crate) fn from_env() -> Option<Self> {
        let (hostname, socket) = match (
            std::env::var("SNI_PASSTHROUGH_HOST").ok(),
            std::env::var_os("SNI_PASSTHROUGH_SOCKET"),
        ) {
            (None, None) => return None,
            (Some(hostname), Some(socket)) => (hostname, PathBuf::from(socket)),
            _ => panic!("SNI passthrough requires both a host and a Unix socket"),
        };
        assert!(
            socket.is_absolute(),
            "SNI passthrough socket must be absolute"
        );
        rustls::pki_types::DnsName::try_from(hostname.as_str())
            .expect("invalid SNI passthrough host");
        Some(Self {
            hostname: hostname.into(),
            socket: socket.into(),
        })
    }

    pub(crate) fn hostname(&self) -> &str {
        &self.hostname
    }

    async fn forward(&self, mut client: TcpStream) -> io::Result<()> {
        let peer = client.peer_addr()?;
        let local = client.local_addr()?;
        let peer_ip = peer.ip().to_canonical();
        let local_ip = local.ip().to_canonical();
        let protocol = if peer_ip.is_ipv4() { "TCP4" } else { "TCP6" };
        let header = format!(
            "PROXY {protocol} {peer_ip} {local_ip} {} {}\r\n",
            peer.port(),
            local.port()
        );
        client.set_nodelay(true)?;
        let mut backend =
            timeout(Duration::from_secs(2), UnixStream::connect(&*self.socket)).await??;
        timeout(Duration::from_secs(2), backend.write_all(header.as_bytes())).await??;
        copy_bidirectional(&mut client, &mut backend).await?;
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct SniAcceptor<A> {
    inner: Capped<A>,
    route: Option<Route>,
}

impl<A> SniAcceptor<A> {
    pub(crate) fn new(inner: Capped<A>, route: Option<Route>) -> Self {
        Self { inner, route }
    }
}

impl<A, S> Accept<TcpStream, S> for SniAcceptor<A>
where
    A: Accept<TcpStream, S> + Clone + Send + 'static,
    A::Future: Send + 'static,
    S: Send + 'static,
{
    type Stream = A::Stream;
    type Service = Counted<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(A::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let Some(route) = self.route.clone() else {
            return self.inner.accept(stream, service);
        };
        // Here, as what goes to the other application counts too.
        let Some(socket) = crate::drops::socket(&stream) else {
            return Box::pin(async { Err(io::ErrorKind::ConnectionAborted.into()) });
        };
        let inner = self.inner.clone();
        Box::pin(async move {
            if timeout(
                Duration::from_secs(2),
                matches_sni(&stream, route.hostname()),
            )
            .await
            .unwrap_or(false)
            {
                // The other application serves it from here. On its own task: axum-server
                // drops this future the moment a graceful shutdown starts.
                tokio::spawn(async move {
                    let _socket = socket;
                    route.forward(stream).await
                });
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
            }
            inner.accept_in(socket, stream, service).await
        })
    }
}

async fn matches_sni(stream: &TcpStream, hostname: &str) -> bool {
    const MAX_PEEK: usize = 64 * 1024;
    let mut bytes = vec![0; 4096];
    let mut parsed = 0;
    let mut acceptor = rustls::server::Acceptor::default();
    loop {
        let Ok(size) = stream.peek(&mut bytes).await else {
            return false;
        };
        if size == 0 {
            return false;
        }
        let mut unread = &bytes[parsed..size];
        while !unread.is_empty() {
            if !matches!(acceptor.read_tls(&mut unread), Ok(n) if n > 0) {
                return false;
            }
            match acceptor.accept() {
                Ok(Some(hello)) => {
                    return hello
                        .client_hello()
                        .server_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case(hostname));
                }
                Ok(None) => {}
                Err(_) => return false,
            }
        }
        parsed = size;
        if size == bytes.len() {
            if size == MAX_PEEK {
                return false;
            }
            bytes.resize(size * 2, 0);
        }
        // A peek leaves bytes pending, so readiness alone cannot wait for more.
        sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_server::accept::DefaultAcceptor;
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, UnixListener},
    };

    /// axum-server drops a pending accept when a graceful shutdown starts: a
    /// passed-through connection must outlive it.
    #[tokio::test]
    async fn a_passed_through_connection_outlives_its_accept() {
        let socket = std::env::temp_dir().join(format!("connguard-sni-{}", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let backend = UnixListener::bind(&socket).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = "other.example".try_into().unwrap();
        let mut hello = Vec::new();
        rustls::ClientConnection::new(Arc::new(tls), name)
            .unwrap()
            .write_tls(&mut hello)
            .unwrap();
        client.write_all(&hello).await.unwrap();

        let route = Route {
            hostname: "other.example".into(),
            socket: Arc::new(socket.clone()),
        };
        let (stream, _) = listener.accept().await.unwrap();
        let accept =
            SniAcceptor::new(Capped(DefaultAcceptor::new()), Some(route)).accept(stream, ());
        let ended = timeout(Duration::from_secs(5), accept)
            .await
            .expect("the accept to end while the connection is open");
        assert_eq!(
            ended.err().map(|e| e.kind()),
            Some(io::ErrorKind::ConnectionAborted)
        );

        let (mut served, _) = timeout(Duration::from_secs(5), backend.accept())
            .await
            .expect("the forwarded connection")
            .unwrap();
        std::fs::remove_file(&socket).unwrap();
        served.write_all(b"still here").await.unwrap();
        let mut answer = [0; 10];
        timeout(Duration::from_secs(5), client.read_exact(&mut answer))
            .await
            .expect("the answer")
            .unwrap();
        assert_eq!(&answer, b"still here");
    }
}
