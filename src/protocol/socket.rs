//! The WebSocket to WhatsApp: connects, does the handshake, then carries nodes.
use super::{
    codec,
    node::Node,
    noise::{self, Cipher, Frames, Handshake},
};
use anyhow::{Context, Result};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt, future::poll_fn};
use libsignal_protocol::KeyPair;
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, Request},
    },
};

const URL: &str = "wss://web.whatsapp.com/ws/chat";
const ORIGIN: HeaderValue = HeaderValue::from_static("https://web.whatsapp.com");
const CONNECT_LIMIT: Duration = Duration::from_secs(20);

type Stream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// One open connection.
pub trait Wire: Send {
    /// May be cancelled: the node is then sent completely or not at all.
    fn send(&mut self, node: &Node) -> impl Future<Output = Result<()>> + Send;
    /// The next node, or None once the server has closed the connection. May be cancelled without losing anything.
    fn recv(&mut self) -> impl Future<Output = Result<Option<Node>>> + Send;
    fn close(&mut self) -> impl Future<Output = ()> + Send;
}

pub struct Socket {
    stream: Stream,
    frames: Frames,
    sending: Cipher,
    receiving: Cipher,
}

/// Connects and logs in. `payload` is an encoded `ClientPayload`: either a registration (new device) or a login.
/// `routing` is what the server sent in `edge_routing` last time, if anything.
pub async fn connect(noise: &KeyPair, payload: &[u8], routing: Option<&[u8]>) -> Result<Socket> {
    let opening = open(URL, &noise::ROOT, noise, payload, routing);
    timeout(CONNECT_LIMIT, opening).await.context("WhatsApp did not answer in time")?
}

async fn open(url: &str, root: &[u8; 32], noise: &KeyPair, payload: &[u8], routing: Option<&[u8]>) -> Result<Socket> {
    let routing = routing.filter(|routing| !routing.is_empty());
    let (handshake, first) = Handshake::start(routing)?;
    let (mut stream, _) = connect_async(request(url, routing)?).await.context("could not connect to WhatsApp")?;
    stream.send(Message::binary(first)).await?;
    let mut frames = Frames::default();
    let answer = next_frame(&mut stream, &mut frames).await?;
    let answer = answer.context("WhatsApp closed the connection during the handshake")?;
    let (last, sending, receiving) = handshake.finish(&answer, root, noise, payload)?;
    stream.send(Message::binary(last)).await?;
    Ok(Socket { stream, frames, sending, receiving })
}

fn request(url: &str, routing: Option<&[u8]>) -> Result<Request<()>> {
    let query = routing.map(|routing| format!("?ED={}", BASE64_URL_SAFE_NO_PAD.encode(routing))).unwrap_or_default();
    let mut request = format!("{url}{query}").into_client_request()?;
    request.headers_mut().insert("Origin", ORIGIN);
    Ok(request)
}

/// None once the connection is closed.
async fn next_frame(stream: &mut Stream, frames: &mut Frames) -> Result<Option<Vec<u8>>> {
    loop {
        if let Some(frame) = frames.next() {
            return Ok(Some(frame));
        }
        match stream.next().await {
            Some(Ok(Message::Binary(data))) => frames.feed(&data),
            None | Some(Ok(Message::Close(_))) => return Ok(None),
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(error).context("lost the connection to WhatsApp"),
        }
    }
}

impl Wire for Socket {
    async fn send(&mut self, node: &Node) -> Result<()> {
        // Encrypt only once there is room. The server could not read anything after a frame that never reached it.
        poll_fn(|context| self.stream.poll_ready_unpin(context)).await?;
        let frame = noise::frame(&self.sending.seal(&codec::encode(node))?)?;
        self.stream.start_send_unpin(Message::binary(frame))?;
        Ok(self.stream.flush().await?)
    }

    async fn close(&mut self) {
        // The connection may be dead already, and nothing depends on a polite goodbye.
        let _ = timeout(Duration::from_secs(2), SinkExt::close(&mut self.stream)).await;
    }

    async fn recv(&mut self) -> Result<Option<Node>> {
        let Some(frame) = next_frame(&mut self.stream, &mut self.frames).await? else { return Ok(None) };
        let node = codec::decode(&self.receiving.open(&frame)?)?;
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
    async fn session(last: Vec<Message>, polite: bool) -> Socket {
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
        open(&url, &root, &fake::pair(), b"payload", Some(&[])).await.unwrap()
    }

    #[tokio::test]
    async fn carries_nodes_both_ways_until_the_server_closes() {
        for (last, polite) in [(vec![Message::Ping("x".into()), Message::Close(None)], false), (vec![], true)] {
            let mut socket = session(last, polite).await;
            assert_eq!(socket.recv().await.unwrap(), Some(Node::new("one")));
            assert_eq!(socket.recv().await.unwrap(), Some(Node::new("two")));
            let node = Node::new("iq").attr("id", 1).bytes([9; 70_000]);
            socket.send(&node).await.unwrap();
            assert_eq!(socket.recv().await.unwrap(), Some(node));
            assert_eq!(socket.recv().await.unwrap(), None);
            socket.close().await;
        }
    }

    #[tokio::test]
    async fn a_forged_or_lost_connection_is_an_error() {
        let forged = Message::binary(frame(&[0; 20]).unwrap());
        for (last, reason) in [(vec![forged], "damaged on the way"), (vec![], "lost the connection")] {
            let mut socket = session(last, false).await;
            socket.send(&Node::new("iq")).await.unwrap();
            for _ in 0..3 {
                assert!(socket.recv().await.unwrap().is_some());
            }
            let error = socket.recv().await.unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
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
