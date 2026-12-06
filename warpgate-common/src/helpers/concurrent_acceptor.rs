use std::future::Future;
use std::io::Result as IoResult;
use std::time::Duration;

use futures::StreamExt;
use futures::stream::{BoxStream, unfold};
use poem::http::uri::Scheme;
use poem::listener::Acceptor;
use poem::web::{LocalAddr, RemoteAddr};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tracing::debug;

use crate::helpers::net::connection_setup_slots;

/// poem::Acceptor::accept return
pub type Accepted<Io> = (Io, LocalAddr, RemoteAddr, Scheme);

const CONNECTION_BACKLOG: usize = 1024;

/// A sleep prevents CPU loop for persistent errors (e.g. fd exhaustion)
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// A poem Acceptor that runs connection setup (PROXY protocol header recv etc)
/// in a separate task instead of on the accept loop
///
/// This prevents a stalled peer from holding up the queue
///
/// Backpressure path is poem -> `connections` channel -> OS socket
///
/// The inner acceptor (and so the listen socket) is owned by this value and
/// driven from [`Acceptor::accept`], not from a background task: dropping a
/// `ConcurrentAcceptor` closes the socket before `drop` returns, so the same
/// address can be bound again right away. Connections that already finished
/// setup are not affected; ones still in setup are dropped.
pub struct ConcurrentAcceptor<Io> {
    local_addr: Vec<LocalAddr>,
    connections: mpsc::Receiver<IoResult<Accepted<Io>>>,
    /// Takes one connection from the inner acceptor and spawns its setup per
    /// item (`Err` = the inner accept failed)
    accept_next: BoxStream<'static, IoResult<()>>,
}

impl<Io> ConcurrentAcceptor<Io>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    /// accept connections from `inner` and map them via `setup`
    pub fn new<A, F, Fut>(inner: A, setup: F) -> Self
    where
        A: Acceptor + 'static,
        F: FnMut(Accepted<A::Io>) -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<Accepted<Io>>> + Send + 'static,
    {
        let local_addr = inner.local_addr();
        let (tx, connections) = mpsc::channel(CONNECTION_BACKLOG);
        let setups = connection_setup_slots();

        // The state lives inside the stream between items, so a `next()`
        // dropped mid-accept by `accept`'s select loses nothing.
        let accept_next = unfold(
            (inner, setup, tx, setups),
            |(mut inner, mut setup, tx, setups)| async move {
                // The semaphore is never closed, but end rather than unwrap.
                let permit = setups.clone().acquire_owned().await.ok()?;
                let result = match inner.accept().await {
                    Ok(accepted) => {
                        let prepared = setup(accepted);
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            match prepared.await {
                                Ok(accepted) => {
                                    let _ = tx.send(Ok(accepted)).await;
                                }
                                Err(error) => debug!("Dropping connection: {error:#}"),
                            }
                            drop(permit);
                        });
                        Ok(())
                    }
                    Err(error) => {
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        Err(error)
                    }
                };
                Some((result, (inner, setup, tx, setups)))
            },
        )
        .fuse()
        .boxed();

        Self {
            local_addr,
            connections,
            accept_next,
        }
    }
}

impl<Io> Acceptor for ConcurrentAcceptor<Io>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Io = Io;

    fn local_addr(&self) -> Vec<LocalAddr> {
        self.local_addr.clone()
    }

    async fn accept(&mut self) -> IoResult<Accepted<Io>> {
        loop {
            tokio::select! {
                biased;
                connection = self.connections.recv() => {
                    return connection
                        .unwrap_or_else(|| Err(std::io::Error::other("Listener stopped")));
                }
                Some(accepted) = self.accept_next.next() => accepted?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use poem::listener::{Acceptor, Listener, TcpListener};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    use super::*;
    use crate::ListenEndpoint;

    async fn acceptor_on(endpoint: &ListenEndpoint) -> ConcurrentAcceptor<poem::listener::BoxIo> {
        let inner = endpoint.poem_acceptor().await.unwrap();
        ConcurrentAcceptor::new(inner, |accepted| async move { Ok(accepted) })
    }

    /// Accept one connection through `acceptor` and check bytes flow both
    /// ways, so the inner acceptor is known to be in use.
    async fn round_trip(
        acceptor: &mut ConcurrentAcceptor<poem::listener::BoxIo>,
        address: SocketAddr,
    ) {
        let (accepted, client) = timeout(Duration::from_secs(5), async {
            tokio::join!(acceptor.accept(), TcpStream::connect(address))
        })
        .await
        .expect("timed out accepting a connection");
        let (mut server_side, ..) = accepted.unwrap();
        let mut client = client.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        server_side.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
    }

    /// A listener restart drops the old acceptor and binds the same address
    /// straight away, with nothing in between that would let another task
    /// run. The old socket must already be closed by then, or the bind fails
    /// with "address in use". On a single-threaded runtime nothing else can
    /// run before the bind, so a socket closed later by some other task
    /// fails this test every time.
    #[tokio::test]
    async fn dropping_the_acceptor_frees_the_address_immediately() {
        let address = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap()
            .local_addr()
            .into_iter()
            .find_map(|address| address.0.as_socket_addr().copied())
            .unwrap();
        let endpoint = ListenEndpoint::from(address);

        let mut acceptor = acceptor_on(&endpoint).await;
        for rebind in 0..20 {
            round_trip(&mut acceptor, address).await;
            drop(acceptor);
            acceptor = match endpoint.poem_acceptor().await {
                Ok(inner) => ConcurrentAcceptor::new(inner, |accepted| async move { Ok(accepted) }),
                Err(error) => panic!("rebind {rebind} failed: {error}"),
            };
        }
        round_trip(&mut acceptor, address).await;
    }
}
