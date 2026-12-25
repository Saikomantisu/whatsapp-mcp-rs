//! The WebSocket to WhatsApp: connects, does the handshake, then carries nodes.
use super::{
    codec,
    node::Node,
    noise::{self, Cipher, Frames, Handshake},
};
use anyhow::{Context, Result};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use futures_util::{
    SinkExt, Stream, StreamExt,
    future::poll_fn,
    stream::{SplitSink, SplitStream},
};
use libsignal_protocol::KeyPair;
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{
        Error, Message,
        client::IntoClientRequest,
        http::{HeaderValue, Request},
    },
};

const URL: &str = "wss://web.whatsapp.com/ws/chat";
const ORIGIN: HeaderValue = HeaderValue::from_static("https://web.whatsapp.com");
const CONNECT_LIMIT: Duration = Duration::from_secs(20);

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct Sender {
    sink: SplitSink<Socket, Message>,
    cipher: Cipher,
}

pub struct Receiver {
    stream: SplitStream<Socket>,
    frames: Frames,
    cipher: Cipher,
}

/// Connects and logs in. `payload` is an encoded `ClientPayload`: either a registration (new device) or a login.
/// `routing` is what the server sent in `edge_routing` last time, if anything.
pub async fn connect(noise: &KeyPair, payload: &[u8], routing: Option<&[u8]>) -> Result<(Sender, Receiver)> {
    // Without this, rustls has no encryption to work with. It fails when that was already done, which is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let opening = open(URL, &noise::ROOT, noise, payload, routing);
    timeout(CONNECT_LIMIT, opening).await.context("WhatsApp did not answer in time")?
}

async fn open(
    url: &str,
    root: &[u8; 32],
    noise: &KeyPair,
    payload: &[u8],
    routing: Option<&[u8]>,
) -> Result<(Sender, Receiver)> {
    let (handshake, first) = Handshake::start(routing)?;
    let (mut socket, _) = connect_async(request(url, routing)?).await.context("could not connect to WhatsApp")?;
    socket.send(Message::binary(first)).await?;
    let mut frames = Frames::default();
    let answer = next_frame(&mut socket, &mut frames).await?;
    let answer = answer.context("WhatsApp closed the connection during the handshake")?;
    let (last, send, receive) = handshake.finish(&answer, root, noise, payload)?;
    socket.send(Message::binary(last)).await?;
    let (sink, stream) = socket.split();
    Ok((Sender { sink, cipher: send }, Receiver { stream, frames, cipher: receive }))
}

fn request(url: &str, routing: Option<&[u8]>) -> Result<Request<()>> {
    let routing = routing.filter(|routing| !routing.is_empty()).map(|routing| BASE64_URL_SAFE_NO_PAD.encode(routing));
    let query = routing.map(|routing| format!("?ED={routing}")).unwrap_or_default();
    let mut request = format!("{url}{query}").into_client_request()?;
    request.headers_mut().insert("Origin", ORIGIN);
    Ok(request)
}

/// None once the connection is closed.
async fn next_frame(
    stream: &mut (impl Stream<Item = Result<Message, Error>> + Unpin),
    frames: &mut Frames,
) -> Result<Option<Vec<u8>>> {
    loop {
        if let Some(frame) = frames.next() {
            return Ok(Some(frame));
        }
        match stream.next().await {
            Some(Ok(Message::Binary(data))) => frames.feed(&data),
            None | Some(Ok(Message::Close(_)) | Err(Error::ConnectionClosed)) => return Ok(None),
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(error).context("lost the connection to WhatsApp"),
        }
    }
}

impl Sender {
    /// May be cancelled: the node is then sent completely or not at all.
    pub async fn send(&mut self, node: &Node) -> Result<()> {
        // Encrypt only once there is room. The server could not read anything after a frame that never reached it.
        poll_fn(|context| self.sink.poll_ready_unpin(context)).await?;
        let frame = noise::frame(&self.cipher.seal(&codec::encode(node))?)?;
        self.sink.start_send_unpin(Message::binary(frame))?;
        Ok(self.sink.flush().await?)
    }

    pub async fn close(&mut self) {
        // The connection may be dead already, and nothing depends on a polite goodbye.
        let _ = timeout(Duration::from_secs(2), self.sink.close()).await;
    }
}

impl Receiver {
    /// The next node, or None once the server has closed the connection. May be cancelled without losing anything.
    pub async fn recv(&mut self) -> Result<Option<Node>> {
        let Some(frame) = next_frame(&mut self.stream, &mut self.frames).await? else { return Ok(None) };
        let node = codec::decode(&self.cipher.open(&frame)?)?;
        // The server's own way to say that it is about to close.
        Ok(Some(node).filter(|node| node.tag != "xmlstreamend"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::noise::{fake, frame};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    /// Connects to a fake server that echoes one node, sends `last`, then drops or closes the connection.
    async fn session(last: Vec<Message>, polite: bool) -> (Sender, Receiver) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (url, server) = (format!("ws://{}/ws/chat", listener.local_addr().unwrap()), fake::Server::new());
        let root = server.root();
        tokio::spawn(async move {
            let mut socket = accept_async(listener.accept().await.unwrap().0).await.unwrap();
            let first = socket.next().await.unwrap().unwrap().into_data();
            let (answer, waiting) = server.answer(&first[7..]);
            // One byte per message.
            for byte in frame(&answer).unwrap() {
                socket.send(Message::binary(vec![byte])).await.unwrap();
            }
            let finish = socket.next().await.unwrap().unwrap().into_data();
            let (_, payload, mut send, mut receive) = waiting.finish(&finish[3..]);
            assert_eq!(payload, b"payload");
            // Two nodes in one message.
            let mut seal = |node: &Node| frame(&send.seal(&codec::encode(node)).unwrap()).unwrap();
            let both = [seal(&Node::new("one")), seal(&Node::new("two"))].concat();
            socket.send(Message::binary(both)).await.unwrap();
            let heard = socket.next().await.unwrap().unwrap().into_data();
            let heard = codec::decode(&receive.open(&heard[3..]).unwrap()).unwrap();
            socket.send(Message::binary(seal(&heard))).await.unwrap();
            for message in last {
                socket.send(message).await.unwrap();
            }
            if polite {
                socket.send(Message::binary(seal(&Node::new("xmlstreamend")))).await.unwrap();
            }
        });
        open(&url, &root, &fake::pair(), b"payload", None).await.unwrap()
    }

    #[tokio::test]
    async fn carries_nodes_both_ways_until_the_server_closes() {
        for (last, polite) in [(vec![Message::Ping("x".into()), Message::Close(None)], false), (vec![], true)] {
            let (mut sender, mut receiver) = session(last, polite).await;
            assert_eq!(receiver.recv().await.unwrap(), Some(Node::new("one")));
            assert_eq!(receiver.recv().await.unwrap(), Some(Node::new("two")));
            let node = Node::new("iq").attr("id", 1).bytes([9; 70_000]);
            sender.send(&node).await.unwrap();
            assert_eq!(receiver.recv().await.unwrap(), Some(node));
            assert_eq!(receiver.recv().await.unwrap(), None);
            sender.close().await;
        }
    }

    #[tokio::test]
    async fn a_forged_or_lost_connection_is_an_error() {
        for last in [vec![Message::binary(frame(&[0; 20]).unwrap())], vec![]] {
            let (mut sender, mut receiver) = session(last, false).await;
            sender.send(&Node::new("iq")).await.unwrap();
            for _ in 0..3 {
                assert!(receiver.recv().await.unwrap().is_some());
            }
            assert!(receiver.recv().await.is_err());
        }
    }

    #[test]
    fn asks_like_a_browser() {
        let plain = request(URL, None).unwrap();
        assert_eq!(plain.uri(), "wss://web.whatsapp.com/ws/chat");
        assert_eq!(plain.headers()["origin"], "https://web.whatsapp.com");
        assert_eq!(request(URL, Some(&[251, 255, 1])).unwrap().uri(), "wss://web.whatsapp.com/ws/chat?ED=-_8B");
    }
}
