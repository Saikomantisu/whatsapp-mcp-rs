//! The whole client against a fake server that speaks in nodes. Time is simulated, so waiting costs nothing.
use super::{
    live::{Beat, Pulse},
    *,
};
use crate::protocol::{
    SERVER,
    message::plaintexts,
    node::Node,
    noise::fake::pair,
    pairing::tests::phone as scan,
    proto::message::{DeviceSentMessage, Ignored, ProtocolMessage},
    session::Kind,
};
use prost::Message as _;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::SystemTime,
};
use tempfile::TempDir;
use tokio::{join, time::Instant};

const ME: &str = "911234567890:5@s.whatsapp.net";
const MY_LID: &str = "99:5@lid";
const ANN: &str = "15550002222@s.whatsapp.net";
const ANN_LID: &str = "900000000002@lid";

fn jid(text: &str) -> Jid {
    text.parse().unwrap()
}
fn text(text: &str) -> Message {
    Message { conversation: Some(text.into()), ..Message::default() }
}
fn node(tag: &str, attrs: &[(&str, &str)]) -> Node {
    attrs.iter().fold(Node::new(tag), |node, (key, value)| node.attr(key, value))
}
fn why<T>(result: Result<T>) -> String {
    format!("{:#}", result.err().expect("this should have failed"))
}

/// The id of a message that left without a confirmation.
fn unconfirmed(sent: &Result<String>) -> Option<&str> {
    sent.as_ref().err()?.downcast_ref::<Unconfirmed>().map(|error| &*error.id)
}

// ---- the network ----

/// Every connection the client makes arrives in the test as a `Server`.
struct FakeNetwork(mpsc::UnboundedSender<Server>);

struct FakeWire {
    to_server: mpsc::UnboundedSender<Node>,
    from_server: mpsc::UnboundedReceiver<Node>,
    /// Pings are answered right here.
    pong: mpsc::UnboundedSender<Node>,
    trouble: Arc<Trouble>,
}

#[derive(Default)]
struct Trouble {
    /// Nothing gets an answer any more, not even a ping.
    silent: AtomicBool,
    /// Writing never finishes.
    stuck: AtomicBool,
}

struct Server {
    /// What the client introduced itself as, and when.
    device: Device,
    since: Instant,
    to_client: mpsc::UnboundedSender<Node>,
    from_client: mpsc::UnboundedReceiver<Node>,
    trouble: Arc<Trouble>,
}

impl Network for FakeNetwork {
    type Wire = FakeWire;
    async fn connect(&self, device: Device) -> Result<FakeWire> {
        let (to_server, from_client) = mpsc::unbounded_channel();
        let (to_client, from_server) = mpsc::unbounded_channel();
        let trouble = Arc::new(Trouble::default());
        let wire = FakeWire { to_server, from_server, pong: to_client.clone(), trouble: trouble.clone() };
        let server = Server { device, since: Instant::now(), to_client, from_client, trouble };
        self.0.send(server).map_err(|_| anyhow!("no network"))?;
        Ok(wire)
    }
}

impl Wire for FakeWire {
    async fn send(&mut self, node: &Node) -> Result<()> {
        if self.trouble.stuck.load(Relaxed) {
            pending::<()>().await;
        }
        if node.get("xmlns") != Some("w:p") {
            self.to_server.send(node.clone())?;
        } else if !self.trouble.silent.load(Relaxed) {
            self.pong.send(result_for(node))?;
        }
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Node>> {
        // `closed` is how a test drops the connection.
        Ok(self.from_server.recv().await.filter(|node| node.tag != "closed"))
    }
    async fn close(&mut self) {}
}

fn result_for(request: &Node) -> Node {
    node("iq", &[("from", SERVER), ("type", "result"), ("id", request.need("id").unwrap())])
}

impl Server {
    fn send(&self, node: Node) {
        self.to_client.send(node).unwrap();
    }
    fn drop_connection(&self) {
        self.send(Node::new("closed"));
    }
    async fn next(&mut self) -> Node {
        let next = timeout(Duration::from_secs(300), self.from_client.recv()).await;
        next.expect("the client sent nothing").expect("the client left")
    }
    async fn expect(&mut self, tag: &str) -> Node {
        let node = self.next().await;
        assert_eq!(node.tag, tag, "{node:?}");
        node
    }
    /// The only answer to a node, and that nothing else was sent. The ping shows that the client has handled it.
    async fn answer_to(&mut self, node: Node) -> Node {
        self.send(node);
        let answer = self.next().await;
        self.quiet().await;
        answer
    }
    async fn quiet(&mut self) {
        self.send(Node::new("iq").attr("type", "get").attr("id", "quiet").attr("xmlns", "urn:xmpp:ping"));
        let pong = self.next().await;
        assert_eq!((pong.get("id"), pong.get("type")), (Some("quiet"), Some("result")), "{pong:?}");
    }

    /// Lets the client log in. Returns the keys it uploads when the server has only `keys_left`.
    async fn welcome(&mut self, keys_left: u32) -> Vec<Node> {
        assert_eq!(self.device.me, Some(jid(ME)), "logs in as a linked device");
        self.send(node("success", &[("lid", MY_LID), ("t", "1700000000")]));
        let count = self.expect("iq").await;
        assert!(count.child("count").is_some());
        let active = self.expect("iq").await;
        assert!((active.get("xmlns"), active.child("active").is_some()) == (Some("passive"), true));
        assert_eq!(self.next().await, Node::new("presence").attr("type", "unavailable"));
        self.send(result_for(&active));
        self.send(result_for(&count).nodes([Node::new("count").attr("value", keys_left)]));
        if keys_left > 5 {
            return vec![];
        }
        let upload = self.expect("iq").await;
        self.send(result_for(&upload));
        upload.children().to_vec()
    }
    async fn no_backlog(&mut self) {
        self.send(Node::new("ib").nodes([node("offline_preview", &[("count", "0")])]));
        assert_eq!(self.expect("ib").await.child("offline_batch").unwrap().get("count"), Some("100"));
        self.send(Node::new("ib").nodes([node("offline", &[("count", "0")])]));
    }
}

// ---- the people ----

/// A device of someone else, or our own phone, with real keys.
struct Person {
    keys: Keys,
    _folder: TempDir,
}

/// The `<user>` that the server answers with: one device's keys, taken from what it uploaded.
/// `nth` picks the one-time key, which the server gives to one person only.
fn bundle(device: &Jid, uploaded: &[Node], nth: usize) -> Node {
    let part = |tag| uploaded.iter().find(|part| part.tag == tag).unwrap().clone();
    let one_time = part("list").children()[nth].clone();
    Node::new("user").attr("jid", device).nodes([part("registration"), part("identity"), part("skey"), one_time])
}

impl Person {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        Self { keys: Keys::open(&folder.path().join("keys.db")).unwrap(), _folder: folder }
    }
    fn bundle(&self, device: &Jid) -> Node {
        let uploaded = self.keys.prekey_upload(1).unwrap();
        self.keys.prekeys_uploaded().unwrap();
        bundle(device, &uploaded, 0)
    }
    /// An encrypted `<message>` to our device. `from` is how the server names the sender.
    fn writes(&self, id: &str, from: &str, message: &Message) -> Node {
        let (kind, bytes) = self.keys.encrypt(&jid(MY_LID), &plaintexts(&jid(MY_LID), message).0).unwrap();
        let enc = Node::new("enc").attr("v", 2).attr("type", kind.as_str()).bytes(bytes);
        node("message", &[("id", id), ("from", from), ("t", "1700000001"), ("type", "text")]).nodes([enc])
    }
    /// Our own message in `<message>`, as this device sees it.
    fn reads(&self, device: &str, sent: &Node) -> Message {
        let copy =
            |sent: &Node| sent.child("participants")?.all("to").find(|to| to.get("jid") == Some(device)).cloned();
        self.opens(copy(sent).expect("no copy for this device").child("enc").unwrap())
    }
    fn opens(&self, enc: &Node) -> Message {
        let kind = if enc.get("type") == Some("pkmsg") { Kind::PreKey } else { Kind::Message };
        let bytes = self.keys.decrypt(&jid(MY_LID), kind, enc.data()).unwrap();
        let padding = usize::from(*bytes.last().unwrap());
        Message::decode(&bytes[..bytes.len() - padding]).unwrap()
    }
}

/// The app: remembers everything it is told, or fails.
#[derive(Default)]
struct App {
    heard: Mutex<Vec<String>>,
    people: Mutex<Vec<(Jid, Jid)>>,
    full: AtomicBool,
    panics: AtomicBool,
    sent: Mutex<Vec<(Jid, String, Message)>>,
}

impl Inbox for App {
    fn linked(&self, me: &Jid, lid: Option<&Jid>) -> Result<()> {
        assert_eq!((me, lid), (&jid(ME), Some(&jid(MY_LID))));
        self.heard.lock().unwrap().push("linked".into());
        Ok(())
    }
    fn same_person(&self, a: &Jid, b: &Jid) -> Result<()> {
        self.people.lock().unwrap().push((a.clone(), b.clone()));
        Ok(())
    }
    fn message(&self, envelope: &Envelope, message: &Message) -> Result<()> {
        assert!(!self.panics.load(Relaxed), "a bug");
        if self.full.load(Relaxed) {
            return Err(rusqlite::Error::InvalidQuery).context("15550002222 is private");
        }
        let who = if envelope.from_me { "me" } else { "them" };
        self.heard.lock().unwrap().push(format!("{} {who}: {}", envelope.chat, message.conversation()));
        Ok(())
    }
    fn sent_before(&self, chat: &Jid, id: &str) -> Option<Message> {
        let sent = self.sent.lock().unwrap();
        sent.iter().find(|(to, sent, _)| to == chat && sent == id).map(|(.., message)| message.clone())
    }
}

struct World {
    folder: TempDir,
    app: Arc<App>,
    link: Handle,
    connections: mpsc::UnboundedReceiver<Server>,
    network: mpsc::UnboundedSender<Server>,
    ann: Person,
    phone: Person,
}

impl World {
    fn new(linked: bool) -> Self {
        let (folder, app) = (tempfile::tempdir().unwrap(), Arc::new(App::default()));
        let path = folder.path().join("keys.db");
        if linked {
            let keys = Keys::open(&path).unwrap();
            let device = keys.device().unwrap();
            let account = b"signed account".to_vec();
            keys.save_device(&Device { me: Some(jid(ME)), lid: Some(jid(MY_LID)), account, ..device }).unwrap();
        }
        let (network, connections) = mpsc::unbounded_channel();
        let link = launch(&path, app.clone(), FakeNetwork(network.clone())).unwrap();
        Self { folder, app, link, connections, network, ann: Person::new(), phone: Person::new() }
    }
    /// A linked client that is logged in and has nothing to catch up on.
    async fn online() -> (Self, Server) {
        let mut world = Self::new(true);
        let mut server = world.connection().await;
        let keys = server.welcome(3).await;
        world.meet(&keys);
        server.no_backlog().await;
        world.until(|state| state.caught_up).await;
        assert_eq!(world.heard(), ["linked"]);
        (world, server)
    }
    /// Ann and our phone get our keys, so that they can write to us.
    fn meet(&self, uploaded: &[Node]) {
        for (nth, person) in [&self.ann, &self.phone].into_iter().enumerate() {
            person.keys.start_session(&jid(MY_LID), &bundle(&jid(MY_LID), uploaded, nth)).unwrap();
        }
    }
    async fn connection(&mut self) -> Server {
        let next = timeout(Duration::from_secs(300), self.connections.recv()).await;
        next.expect("the client did not connect").unwrap()
    }
    async fn no_connection(&mut self) {
        assert!(timeout(Duration::from_secs(3600), self.connections.recv()).await.is_err());
    }
    async fn until(&self, done: impl Fn(&State) -> bool) -> State {
        let waiting = async {
            while !done(&self.link.state()) {
                sleep(Duration::from_millis(10)).await;
            }
        };
        let state = timeout(Duration::from_secs(300), waiting).await;
        state.unwrap_or_else(|_| panic!("still {:?}", self.link.state()));
        self.link.state()
    }
    fn heard(&self) -> Vec<String> {
        std::mem::take(&mut *self.app.heard.lock().unwrap())
    }
    fn say(&self, words: &str) -> BoxFuture<'_, Result<String>> {
        self.link.send(jid(ANN_LID), text(words))
    }

    /// Whose keys the server hands out for a device. It has some for our own as well.
    fn person(&self, device: &str) -> Option<&Person> {
        match device {
            ANN | ANN_LID => Some(&self.ann),
            "911234567890@s.whatsapp.net" | "99@lid" | ME | MY_LID => Some(&self.phone),
            _ => None,
        }
    }
    /// The server's answer about devices and keys, or None for anything else. Ann has a laptop without keys.
    fn look_up(&self, request: &Node) -> Option<Node> {
        if let Some(asked) = request.child("key") {
            let bundles = asked.all("user").map(|user| {
                let device = user.get("jid").unwrap();
                let missing = || node("user", &[("jid", device)]).nodes([node("error", &[("code", "404")])]);
                self.person(device).map_or_else(missing, |person| person.bundle(&jid(device)))
            });
            return Some(result_for(request).nodes([Node::new("list").nodes(bundles.collect::<Vec<_>>())]));
        }
        let users = request.child("usync")?.child("list")?.all("user").map(|user| {
            let who = user.get("jid").unwrap();
            let ann = who == ANN || who == ANN_LID;
            let devices: &[&str] = if ann { &["0", "2"] } else { &["0", "5"] };
            let devices: Vec<_> = devices.iter().map(|id| node("device", &[("id", id), ("key-index", "1")])).collect();
            let devices = Node::new("devices").nodes([Node::new("device-list").nodes(devices)]);
            let lid = node("lid", &[("val", if ann { ANN_LID } else { "99@lid" })]);
            node("user", &[("jid", who)]).nodes([devices, lid])
        });
        let list = Node::new("list").nodes(users.collect::<Vec<_>>());
        Some(result_for(request).nodes([Node::new("usync").nodes([list])]))
    }
    /// The next node from the client that is not a question about devices or keys. Those are answered.
    async fn serve(&self, server: &mut Server) -> Node {
        loop {
            let node = server.next().await;
            match self.look_up(&node) {
                Some(answer) => server.send(answer),
                None => return node,
            }
        }
    }
    /// Sends a text and lets the server accept it.
    async fn sends(&self, server: &mut Server, to: &str, words: &str) -> Node {
        let accept = async {
            let message = self.serve(server).await;
            assert_eq!(message.tag, "message", "{message:?}");
            server.send(accepted(&message));
            message
        };
        let (id, message) = join!(self.link.send(jid(to), text(words)), accept);
        assert_eq!(Some(id.unwrap().as_str()), message.get("id"));
        message
    }
}

fn accepted(message: &Node) -> Node {
    node("ack", &[("class", "message"), ("id", message.need("id").unwrap()), ("from", message.need("to").unwrap())])
}

// ---- linking ----

fn offer(codes: usize) -> Node {
    let codes: Vec<_> = (1..=codes).map(|n| Node::new("ref").bytes(format!("code{n}"))).collect();
    node("iq", &[("type", "set"), ("id", "7"), ("xmlns", "md")]).nodes([Node::new("pair-device").nodes(codes)])
}

#[tokio::test(start_paused = true)]
async fn links_then_talks_across_restarts() {
    let mut world = World::new(false);
    let mut server = world.connection().await;
    assert!(server.device.me.is_none(), "introduces itself as a new device");
    assert!(why(world.say("too early").await).contains("the message was not sent: not connected"));

    server.send(offer(6));
    assert_eq!(server.next().await, node("iq", &[("to", SERVER), ("type", "result"), ("id", "7")]));
    let state = world.until(|state| state.qr.is_some()).await;
    assert!(state.qr.unwrap().contains("#code1,") && state.connection == Connection::Connecting);
    let account = pair();
    server.send(scan(&server.device.adv_secret, &server.device.identity, &account, &account));
    let reply = server.expect("iq").await;
    assert!(reply.child("pair-device-sign").is_some());
    let saved = Keys::open(&world.folder.path().join("keys.db")).unwrap().device().unwrap();
    assert_eq!((saved.me, saved.lid), (Some(jid(ME)), Some(jid(MY_LID))), "saved before the reply went out");
    world.until(|state| state.qr.is_none()).await;

    let before = Instant::now();
    server.send(node("stream:error", &[("code", "515")]));
    let mut server = world.connection().await;
    assert_eq!(server.since, before, "at once");
    let keys = server.welcome(0).await;
    assert_eq!(keys.iter().find(|part| part.tag == "list").unwrap().children().len(), 812);
    world.until(|state| state.connection == Connection::Open).await;
    assert_eq!(world.heard(), ["linked"]);
    assert!(!world.link.state().caught_up);
    server.no_backlog().await;
    world.until(|state| state.caught_up).await;

    world.meet(&keys);
    let hello = world.ann.writes("A1", ANN_LID, &text("hello")).attr("sender_pn", ANN).attr("notify", "Ann");
    let receipt = server.answer_to(hello).await;
    assert_eq!(receipt, node("receipt", &[("id", "A1"), ("to", ANN_LID), ("type", "inactive")]));
    assert_eq!(world.heard(), ["900000000002@lid them: hello"]);
    assert!(world.app.people.lock().unwrap().contains(&(jid(ANN), jid(ANN_LID))));

    let sent = world.sends(&mut server, ANN_LID, "hi Ann").await;
    assert_eq!(sent.get("to"), Some(ANN_LID));
    let to: Vec<_> = sent.child("participants").unwrap().all("to").map(|to| to.get("jid").unwrap()).collect();
    assert_eq!(to, [ANN_LID, "99@lid"], "not to ourselves, and not to the laptop without keys");
    assert_eq!(world.ann.reads(ANN_LID, &sent), text("hi Ann"));
    let copy = DeviceSentMessage { destination_jid: Some(ANN_LID.into()), message: Some(Box::new(text("hi Ann"))) };
    assert_eq!(world.phone.reads("99@lid", &sent).device_sent_message, Some(Box::new(copy)));

    world.link.stop().await;
    assert_eq!(world.link.state().connection, Connection::Offline);
    let path = world.folder.path().join("keys.db");
    world.link = launch(&path, world.app.clone(), FakeNetwork(world.network.clone())).unwrap();
    let mut server = world.connection().await;
    server.welcome(800).await;
    server.no_backlog().await;
    server.answer_to(world.ann.writes("A2", ANN_LID, &text("still there?"))).await;
    // The phone's copy of what the user wrote there.
    let wrapped = DeviceSentMessage { message: Some(Box::new(text("on my phone"))), ..DeviceSentMessage::default() };
    let wrapped = Message { device_sent_message: Some(Box::new(wrapped)), ..Message::default() };
    let own = world.phone.writes("P1", "99@lid", &wrapped).attr("recipient", ANN_LID);
    let receipt = server.answer_to(own).await;
    assert_eq!((receipt.get("type"), receipt.get("recipient")), (Some("sender"), Some(ANN_LID)));
    let expected = ["linked", "900000000002@lid them: still there?", "900000000002@lid me: on my phone"];
    assert_eq!(world.heard(), expected);
    let sent = world.sends(&mut server, ANN_LID, "yes").await;
    assert_eq!(world.ann.reads(ANN_LID, &sent), text("yes"));
}

#[tokio::test(start_paused = true)]
async fn qr_codes_change_and_run_out_until_woken() {
    let mut world = World::new(false);
    for round in 0..2 {
        let mut server = world.connection().await;
        let start = Instant::now();
        server.send(offer(3));
        server.expect("iq").await;
        for (code, until) in [("#code1,", 60), ("#code2,", 80), ("#code3,", 100)] {
            world.until(|state| state.qr.as_ref().is_some_and(|qr| qr.contains(code))).await;
            if round == 0 && until == 80 {
                // The secret is replaced, not the code.
                let old = world.link.state().qr;
                let refresh = node("notification", &[("type", "companion_reg_refresh"), ("id", "9"), ("from", SERVER)]);
                let ack = server.answer_to(refresh.nodes([Node::new("companion_reg_refresh")])).await;
                assert_eq!((ack.tag.as_str(), ack.get("class")), ("ack", Some("notification")));
                let new = world.link.state().qr;
                assert!(new != old && new.unwrap().contains(code));
            }
            let shown = world.link.state().qr;
            world.until(|state| state.qr != shown).await;
            assert_eq!(start.elapsed().as_secs(), until);
        }
        let state = world.link.state();
        assert_eq!((state.connection, state.qr), (Connection::Offline, None));
        assert!(state.detail.unwrap().contains("QR code"));
        world.no_connection().await;
        world.link.wake();
    }
}

#[tokio::test(start_paused = true)]
async fn a_false_pairing_is_refused() {
    let mut world = World::new(false);
    let server = world.connection().await;
    server.send(offer(6));
    let (account, other) = (pair(), pair());
    server.send(scan(&[0; 32], &server.device.identity, &account, &other));
    let state = world.until(|state| state.connection == Connection::Offline).await;
    assert!(state.detail.unwrap().starts_with("linking failed"));
    assert!(world.connection().await.device.me.is_none());
}

#[tokio::test(start_paused = true)]
async fn unlinked_on_the_phone_it_starts_over() {
    let (mut world, server) = World::online().await;
    let old = server.device.identity.public_key;
    let removed = Node::new("stream:error").attr("code", 401).nodes([node("conflict", &[("type", "device_removed")])]);
    server.send(removed);
    let mut server = world.connection().await;
    assert!(server.device.me.is_none() && server.device.identity.public_key != old, "a new device");
    server.send(offer(1));
    server.expect("iq").await;
    world.until(|state| state.qr.is_some()).await;
    // The new keys are in a file of their own, not in one that was deleted.
    let on_disk = Keys::open(&world.folder.path().join("keys.db")).unwrap().device().unwrap();
    assert_eq!(on_disk.identity.public_key, server.device.identity.public_key);
    let file = |side| world.folder.path().join(format!("keys.db{side}"));
    assert!(["", "-wal", "-shm"].iter().all(|side| file(side).exists()));
    assert!(world.heard().is_empty());
}

// ---- receiving ----

#[tokio::test(start_paused = true)]
async fn what_the_app_cannot_save_comes_again() {
    let (mut world, mut server) = World::online().await;
    let hello = world.ann.writes("A1", ANN_LID, &text("hello"));
    world.app.full.store(true, Relaxed);
    server.send(hello.clone());
    let mut last = Duration::ZERO;
    for _ in 0..4 {
        let state = world.until(|state| state.connection == Connection::Offline).await;
        let detail = state.detail.unwrap();
        assert!(detail.contains("could not save") && !detail.contains("15550002222"), "{detail}");
        let lost = Instant::now();
        assert!(server.from_client.try_recv().is_err(), "it was not answered");
        server = world.connection().await;
        assert!(lost.elapsed() > last, "each pause is longer, although the login works");
        last = lost.elapsed();
        server.welcome(800).await;
        server.send(Node::new("ib").nodes([Node::new("offline_preview")]));
        server.expect("ib").await;
        server.send(hello.clone().attr("offline", 1));
    }
    world.until(|state| state.connection == Connection::Offline).await;
    world.app.full.store(false, Relaxed);
    let mut server = world.connection().await;
    server.welcome(800).await;
    world.heard();
    assert_eq!(server.answer_to(hello.clone()).await.tag, "receipt");
    assert_eq!(world.heard(), ["900000000002@lid them: hello"]);

    // And once more, because our receipt got lost.
    assert_eq!(server.answer_to(hello).await.get("type"), Some("inactive"));
    assert!(world.heard().is_empty());
}

#[tokio::test(start_paused = true)]
async fn asks_again_for_what_it_cannot_read() {
    let (world, mut server) = World::online().await;
    let mut broken = world.ann.writes("A1", ANN_LID, &text("hello"));
    broken = broken.nodes([node("enc", &[("type", "msg")]).bytes([1, 2, 3])]);
    let mut keys = None;
    for attempt in 1..=5 {
        let ask = server.answer_to(broken.clone()).await;
        assert_eq!((ask.tag.as_str(), ask.get("type"), ask.get("to")), ("receipt", Some("retry"), Some(ANN_LID)));
        assert_eq!(ask.child("retry").unwrap().get("count"), Some(attempt.to_string().as_str()));
        assert_eq!(ask.child("keys").is_some(), attempt > 1);
        keys = Some(ask);
    }
    // She uses the keys that came along.
    world.ann.keys.start_session(&jid(MY_LID), &keys.unwrap()).unwrap();
    let again = world.ann.writes("A1", ANN_LID, &text("hello"));
    assert_eq!(server.answer_to(again).await.get("type"), Some("inactive"));
    assert_eq!(world.heard(), ["900000000002@lid them: hello"]);

    let given_up = server.answer_to(broken.clone()).await;
    assert_eq!((given_up.tag.as_str(), given_up.get("class")), ("ack", Some("message")));
    assert_eq!(server.answer_to(broken.attr("participant", "1@lid")).await.tag, "ack");
}

#[tokio::test(start_paused = true)]
async fn a_message_that_cannot_be_read_is_not_hidden() {
    let (world, mut server) = World::online().await;
    let from = |id, who| node("message", &[("id", id), ("from", who), ("t", "1700000001")]);
    let enc = |kind| node("enc", &[("type", kind)]).bytes([1, 2, 3]);
    let trace = ["900000000002@lid them: "];

    // Only the phone gets the photo.
    let withheld = from("V1", ANN_LID).nodes([node("unavailable", &[("type", "view_once")])]);
    assert_eq!(server.answer_to(withheld).await.tag, "ack");
    assert_eq!(world.heard(), trace);
    server.answer_to(from("U1", ANN_LID).nodes([enc("new kind")])).await;
    assert_eq!(world.heard(), trace);

    // As long as we ask for it, it may still come.
    let hide = |node: Node| node.attr("decrypt-fail", "hide"); // a reaction, for example
    let (first, second) = (vec![hide(enc("msg"))], vec![enc("msg"), hide(Node::new("meta"))]);
    let cases = [("B1", vec![enc("msg")], &trace[..]), ("H1", first, &[]), ("H2", second, &[])];
    for (id, parts, shown) in cases {
        let broken = from(id, ANN_LID).nodes(parts);
        for _ in 1..=5 {
            assert_eq!(server.answer_to(broken.clone()).await.get("type"), Some("retry"));
        }
        assert!(world.heard().is_empty());
        assert_eq!(server.answer_to(broken).await.tag, "ack");
        assert_eq!(world.heard(), shown);
    }

    // Not from a chat between two people.
    server.answer_to(from("P1", "99@lid").attr("category", "peer")).await;
    server.answer_to(from("G1", "123@g.us").attr("participant", ANN_LID)).await;
    assert!(world.heard().is_empty());

    // Not acknowledged until the app has saved it.
    world.app.full.store(true, Relaxed);
    server.send(from("V2", ANN_LID).nodes([Node::new("unavailable")]));
    world.until(|state| state.connection == Connection::Offline).await;
    assert!(server.from_client.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn follows_a_person_from_the_phone_number_to_the_lid() {
    let (world, mut server) = World::online().await;
    server.answer_to(world.ann.writes("A1", ANN, &text("by number"))).await;
    server.answer_to(world.ann.writes("A2", ANN_LID, &text("by lid")).attr("sender_pn", ANN)).await;
    server.answer_to(world.ann.writes("A3", ANN, &text("by number again"))).await;
    let expected = [
        "15550002222@s.whatsapp.net them: by number",
        "900000000002@lid them: by lid",
        "15550002222@s.whatsapp.net them: by number again",
    ];
    assert_eq!(world.heard(), expected);
}

#[tokio::test(start_paused = true)]
async fn groups_and_housekeeping_stay_out_of_the_chats() {
    let (world, mut server) = World::online().await;
    // The first group message sets up the session, and brings a key that we cannot use yet.
    let key = Message { sender_key_distribution_message: Some(Ignored {}), ..Message::default() };
    let mut group = world.ann.writes("G1", "123@g.us", &key).attr("participant", ANN_LID);
    let secret = node("enc", &[("type", "skmsg")]).bytes([9; 40]);
    group = group.clone().nodes([group.children()[0].clone(), secret.clone()]);
    let receipt = server.answer_to(group.clone()).await;
    assert_eq!((receipt.tag.as_str(), receipt.get("participant")), ("receipt", Some(ANN_LID)));
    // Because it was read, we can write back on the same session.
    let sent = world.sends(&mut server, ANN_LID, "hi").await;
    let copy = sent.child("participants").unwrap().all("to").next().unwrap().child("enc").unwrap().clone();
    assert_eq!((copy.get("type"), world.ann.opens(&copy)), (Some("msg"), text("hi")));

    // Not readable at all: still only a receipt.
    let damaged = node("enc", &[("type", "msg")]).bytes([1, 2, 3]);
    let status = node("status", &[("id", "S1"), ("from", "status@broadcast"), ("participant", ANN_LID), ("t", "1")]);
    for unreadable in [group.nodes([damaged.clone(), secret.clone()]), status.nodes([damaged, secret])] {
        assert_eq!(server.answer_to(unreadable).await.get("type"), Some("inactive"));
    }

    let history = ProtocolMessage { r#type: Some(5), ..ProtocolMessage::default() };
    let history = Message { protocol_message: Some(Box::new(history)), ..Message::default() };
    server.send(world.phone.writes("P1", "99@lid", &history).attr("category", "peer"));
    assert_eq!(server.expect("receipt").await.get("type"), Some("peer_msg"));
    assert_eq!(server.expect("receipt").await.get("type"), Some("hist_sync"));
    let receipt = server.answer_to(world.phone.writes("P2", "99@lid", &text("x")).attr("category", "peer")).await;
    assert_eq!(receipt.get("type"), Some("peer_msg"));
    assert!(world.heard().is_empty());
}

#[tokio::test(start_paused = true)]
async fn shows_messages_from_broadcast_lists_and_damaged_ones() {
    let (world, mut server) = World::online().await;
    let list = world.ann.writes("L1", "1700000000@broadcast", &text("new address")).attr("participant", ANN_LID);
    let receipt = server.answer_to(list).await;
    assert_eq!((receipt.get("type"), receipt.get("participant")), (Some("inactive"), Some(ANN_LID)));
    let status = world.ann.writes("L2", "status@broadcast", &text("my day")).attr("participant", ANN_LID);
    assert_eq!(server.answer_to(status).await.get("class"), Some("status"));
    // A business hosted by Meta writes from a server of its own, and is still that person.
    let hosted = [("participant", "15550002222:99@hosted"), ("participant_lid", ANN_LID), ("t", "1")];
    server.answer_to(node("message", &[&[("id", "H1"), ("from", "1700000000@broadcast")], &hosted[..]].concat())).await;
    assert!(world.app.people.lock().unwrap().contains(&(jid(ANN), jid(ANN_LID))));
    // Encrypted correctly, but not a message. The app gets an empty one, which it shows as unsupported.
    let (kind, bytes) = world.ann.keys.encrypt(&jid(MY_LID), &[0xff, 0xff, 1]).unwrap();
    let damaged = Node::new("enc").attr("v", 2).attr("type", kind.as_str()).bytes(bytes);
    let damaged = node("message", &[("id", "D1"), ("from", ANN_LID), ("t", "1700000001")]).nodes([damaged]);
    assert_eq!(server.answer_to(damaged).await.get("type"), Some("inactive"));
    let empty = "1700000000@broadcast them: "; // H1 has no content
    assert_eq!(world.heard(), ["1700000000@broadcast them: new address", empty, "900000000002@lid them: "]);
}

#[tokio::test(start_paused = true)]
async fn catches_up_batch_by_batch() {
    let mut world = World::new(true);
    let mut server = world.connection().await;
    let keys = server.welcome(0).await;
    world.meet(&keys);
    server.send(Node::new("ib").nodes([node("offline_preview", &[("count", "3")])]));
    let batch = Node::new("ib").nodes([node("offline_batch", &[("count", "100")])]);
    assert_eq!(server.next().await, batch);
    let late = |id: &str| world.ann.writes(id, ANN_LID, &text(id)).attr("offline", 0);
    // Slowly, but without a pause of 100 ms.
    for id in ["A1", "A2"] {
        sleep(Duration::from_millis(90)).await;
        server.send(late(id));
        assert_eq!(server.next().await.tag, "receipt");
    }
    let start = Instant::now();
    assert_eq!(server.next().await, batch);
    assert_eq!(start.elapsed().as_millis(), 100);
    // Nothing arrived since, so it does not ask again by itself.
    assert!(timeout(Duration::from_secs(60), server.from_client.recv()).await.is_err());
    assert!(!world.link.state().caught_up);
    let receipt = node("receipt", &[("id", "X"), ("from", ANN_LID), ("offline", "0")]);
    server.send(receipt);
    assert_eq!(server.next().await.tag, "ack");
    assert_eq!(server.next().await, batch);
    server.send(Node::new("ib").nodes([node("offline", &[("count", "3")])]));
    world.until(|state| state.caught_up).await;
    server.answer_to(late("A3")).await;
    assert!(timeout(Duration::from_secs(60), server.from_client.recv()).await.is_err(), "done asking");
    assert_eq!(world.heard().len(), 4);

    server.drop_connection();
    world.until(|state| !state.caught_up).await;
}

#[tokio::test(start_paused = true)]
async fn answers_everything_and_survives_nonsense() {
    let (mut world, mut server) = World::online().await;
    for tag in ["receipt", "notification", "call"] {
        let ack = server.answer_to(node(tag, &[("id", "1"), ("from", ANN_LID), ("type", "new")])).await;
        assert_eq!((ack.tag.as_str(), ack.get("class"), ack.get("to")), ("ack", Some(tag), Some(ANN_LID)));
    }
    let nameless = node("message", &[("id", "M"), ("from", "x@strange"), ("t", "1")]);
    assert_eq!(server.answer_to(nameless).await.get("error"), Some("487"));

    let empty = Node::new;
    let deep = empty("iq").nodes([empty("pair-device").nodes([empty("ref")]), empty("pair-success")]);
    for nonsense in [
        empty("\u{1b}[2Junknown"),
        empty("message"),
        empty("status"),
        empty("receipt"),
        empty("receipt").attr("type", "retry").nodes([empty("retry").attr("count", "x")]),
        empty("notification").attr("type", "devices"),
        empty("notification").attr("type", "encrypt").attr("from", "@@"),
        empty("notification").attr("type", "companion_reg_refresh"),
        empty("call"),
        empty("ack").attr("class", "message").attr("id", "nobody"),
        empty("iq"),
        empty("iq").attr("type", "result"),
        empty("iq").attr("type", "error").attr("id", "nobody"),
        deep.clone(),
        deep.attr("type", "set"),
        empty("ib").nodes([empty("edge_routing"), empty("dirty")]),
        empty("message").attr("id", 1).bytes([0; 9]),
    ] {
        server.send(nonsense);
    }
    server.quiet().await;
    assert_eq!(world.link.state().connection, Connection::Open);
    assert!(world.heard().is_empty());

    // A new route is used for the next connection.
    let routing = Node::new("edge_routing").nodes([Node::new("routing_info").bytes([8, 13])]);
    server.send(Node::new("ib").nodes([routing]));
    server.quiet().await;
    server.drop_connection();
    assert_eq!(world.connection().await.device.routing, Some(vec![8, 13]));
}

#[tokio::test(start_paused = true)]
async fn uploads_keys_when_they_run_low() {
    let mut world = World::new(true);
    let mut server = world.connection().await;
    server.welcome(6).await;
    server.no_backlog().await;
    let low = node("notification", &[("id", "1"), ("from", SERVER), ("type", "encrypt")]);
    assert_eq!(server.answer_to(low.clone()).await.tag, "ack", "says nothing about a count");
    let low = low.nodes([node("count", &[("value", "4")])]);
    server.send(low.clone());
    let upload = server.expect("iq").await;
    assert_eq!((upload.get("xmlns"), upload.get("type")), (Some("encrypt"), Some("set")));
    server.expect("ack").await;
    assert_eq!(server.answer_to(low).await.tag, "ack", "one upload at a time");

    // Refused: asks for the count again after a minute, and offers the same keys.
    server.send(node("iq", &[("type", "error"), ("id", upload.need("id").unwrap())]));
    let start = Instant::now();
    let count = server.expect("iq").await;
    assert_eq!((count.child("count").is_some(), start.elapsed().as_secs()), (true, 60));
    server.send(result_for(&count).nodes([node("count", &[("value", "0")])]));
    assert_eq!(server.expect("iq").await.children(), upload.children());
}

// ---- sending ----

#[tokio::test(start_paused = true)]
async fn asks_for_devices_only_when_needed() {
    let (world, mut server) = World::online().await;
    let is_question = |node: &Node| node.child("usync").is_some();
    let first = async {
        let question = server.next().await;
        assert!(is_question(&question));
        server.send(world.look_up(&question).unwrap());
        // Meanwhile, the client goes on reading.
        server.send(node("call", &[("id", "C"), ("from", ANN_LID)]));
        let bundles = server.next().await;
        assert!(bundles.child("key").is_some());
        assert_eq!(server.next().await.tag, "ack");
        server.send(world.look_up(&bundles).unwrap());
        let message = server.expect("message").await;
        server.send(accepted(&message));
    };
    let (sent, ()) = join!(world.say("one"), first);
    sent.unwrap();

    let say_again = async |server: &mut Server, asks: bool| {
        let next = async {
            let question = server.next().await;
            assert_eq!(is_question(&question), asks);
            server.send(world.look_up(&question).unwrap());
            let message = world.serve(server).await;
            server.send(accepted(&message));
        };
        join!(world.say("again"), next).0.unwrap();
    };
    // Ann's laptop still has no keys. Her list of devices is known.
    for (seconds, asks) in [(200, false), (101, true)] {
        sleep(Duration::from_secs(seconds)).await;
        say_again(&mut server, asks).await;
    }
    // The server may name her by phone number while we know only her LID.
    let changed = node("notification", &[("id", "N"), ("from", ANN), ("type", "devices")]);
    server.answer_to(changed.nodes([Node::new("update")])).await;
    say_again(&mut server, true).await;
}

#[tokio::test(start_paused = true)]
async fn sends_by_phone_number_on_the_session_of_the_lid() {
    let (world, mut server) = World::online().await;
    server.answer_to(world.ann.writes("A1", ANN_LID, &text("hello"))).await;
    let sent = world.sends(&mut server, ANN, "hi").await;
    let copies: Vec<_> = sent.child("participants").unwrap().all("to").collect();
    let to: Vec<_> = copies.iter().map(|to| to.get("jid").unwrap()).collect();
    assert_eq!(to, [ANN, "911234567890@s.whatsapp.net"], "all of one kind");
    assert_eq!(copies[0].child("enc").unwrap().get("type"), Some("msg"), "goes on with the session she started");
    assert_eq!(world.ann.reads(ANN, &sent), text("hi"));
    assert!(world.app.people.lock().unwrap().contains(&(jid(ANN), jid(ANN_LID))));
}

#[tokio::test(start_paused = true)]
async fn writes_to_ourselves() {
    let (world, mut server) = World::online().await;
    let sent = world.sends(&mut server, "99@lid", "note").await;
    assert_eq!(sent.child("participants").unwrap().children().len(), 1);
    assert_eq!(world.phone.reads("99@lid", &sent).device_sent_message.unwrap().destination_jid(), "99@lid");
}

#[tokio::test(start_paused = true)]
async fn news_about_devices_does_not_fail_a_send_under_way() {
    let (world, mut server) = World::online().await;
    world.sends(&mut server, "99@lid", "note to self").await; // from now on we know our own devices, but not Ann's
    let serve = async {
        for question in ["usync", "key"] {
            let asked = server.next().await;
            assert!(asked.child(question).is_some(), "{asked:?}");
            let news = node("notification", &[("id", question), ("from", "777@lid"), ("type", "devices")]);
            server.answer_to(news).await;
            server.send(world.look_up(&asked).unwrap());
        }
        let message = world.serve(&mut server).await;
        server.send(accepted(&message));
    };
    join!(world.say("x"), serve).0.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_failed_send_says_what_happened() {
    let (mut world, mut server) = World::online().await;
    assert!(why(world.link.send(jid("1-2@g.us"), text("x")).await).contains("not sent: it can only go to one"));

    // The server fails to look anyone up, or knows no devices.
    for (reply, reason) in [("error", "refused to look"), ("nobody", "could not look up"), ("none", "none of")] {
        let answer = async {
            let mut question = server.next().await;
            let users = if reply == "none" { world.look_up(&question).unwrap() } else { result_for(&question) };
            let empty = Node::new("usync").nodes([Node::new("list")]);
            server.send(match reply {
                "error" => node("iq", &[("type", "error"), ("id", question.need("id").unwrap())]),
                "nobody" => users.nodes([empty]),
                _ => users,
            });
            if reply == "none" {
                question = server.next().await;
                server.send(result_for(&question).nodes([Node::new("list")]));
            }
        };
        let (sent, ()) = join!(world.say("x"), answer);
        assert_eq!(unconfirmed(&sent), None);
        let why = why(sent);
        assert!(why.starts_with("the message was not sent") && why.contains(reason), "{why}");
        server.quiet().await;
    }

    // Refused.
    for (code, hint) in [("463", "Trying again makes it worse"), ("479", "(error 479)"), ("x", "refused")] {
        let refuse = async {
            let message = world.serve(&mut server).await;
            server.send(accepted(&message).attr("error", code));
        };
        let sent = join!(world.say("x"), refuse).0;
        assert_eq!(unconfirmed(&sent), None);
        assert!(why(sent).contains(hint));
    }

    // Whoever wanted it has given up before the message went out.
    let question = select! {
        _ = world.say("x") => panic!("nobody answered yet"),
        question = server.next() => question,
    };
    server.send(world.look_up(&question).unwrap());
    server.quiet().await;
    server.answer_to(node("notification", &[("id", "N"), ("from", ANN_LID), ("type", "devices")])).await;

    // Never answered, before and after the message went out.
    let start = Instant::now();
    assert!(why(world.say("x").await).contains("not sent: WhatsApp did not answer in time"));
    assert_eq!(start.elapsed().as_secs(), 30);
    server.expect("iq").await;
    let (sent, message) = join!(world.say("x"), world.serve(&mut server));
    assert_eq!(unconfirmed(&sent), message.get("id"));
    assert!(why(sent).contains("did not answer in time. It is unknown whether the message was delivered"));

    // The connection goes away, before and after the message went out.
    server.answer_to(node("notification", &[("id", "N"), ("from", ANN_LID), ("type", "devices")])).await;
    let drop_it = async {
        assert!(server.next().await.child("usync").is_some());
        server.drop_connection();
    };
    assert!(why(join!(world.say("x"), drop_it).0).contains("not sent: the connection to WhatsApp was lost"));
    let mut server = world.connection().await;
    server.welcome(800).await;
    server.no_backlog().await;
    let drop_it = async {
        let message = world.serve(&mut server).await;
        server.drop_connection();
        message
    };
    let (sent, message) = join!(world.say("x"), drop_it);
    assert_eq!(unconfirmed(&sent), message.get("id"));
    assert!(why(sent).contains("was lost. It is unknown whether the message was delivered"));
    assert!(why(world.say("x").await).contains("not connected"));

    let mut server = world.connection().await;
    server.welcome(800).await;
    server.no_backlog().await;
    server.quiet().await;
    // A late answer to the lost message changes nothing, and it is not sent again.
    server.send(accepted(&message));
    server.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn sends_again_when_asked() {
    let (world, mut server) = World::online().await;
    let sent = world.sends(&mut server, ANN_LID, "hi").await;
    let id = sent.get("id").unwrap();
    let retry = |count: u32, from: &str, id: &str| {
        let retry = Node::new("retry").attr("count", count).attr("id", id);
        (node("receipt", &[("id", id), ("from", from), ("type", "retry")]), retry)
    };
    // She lost her session and sends new keys along.
    let (receipt, asks) = retry(2, ANN_LID, id);
    let registration = Node::new("registration").bytes(world.ann.keys.device().unwrap().registration_id.to_be_bytes());
    server.send(receipt.nodes([asks, registration, world.ann.keys.retry_keys().unwrap()]));
    let again = server.expect("message").await;
    assert_eq!(
        (again.get("id"), again.get("to"), again.get("device_fanout")),
        (Some(id), Some(ANN_LID), Some("false"))
    );
    let enc = again.child("enc").unwrap();
    assert_eq!((enc.get("type"), enc.get("count")), (Some("pkmsg"), Some("2")));
    assert_eq!(world.ann.opens(enc), text("hi"));
    assert_eq!(server.expect("ack").await.get("class"), Some("receipt"));

    // Our phone asks without keys: they are fetched. The copy says which chat it belongs to.
    let (receipt, asks) = retry(1, "99@lid", id);
    server.send(receipt.attr("recipient", ANN_LID).nodes([asks]));
    let answers = [server.next().await, server.next().await];
    let question = answers.iter().find(|node| node.tag == "iq").expect("asks for keys");
    server.send(world.look_up(question).unwrap());
    let again = server.expect("message").await;
    assert_eq!((again.get("to"), again.get("recipient")), (Some("99@lid"), Some(ANN_LID)));
    assert!(world.phone.opens(again.child("enc").unwrap()).device_sent_message.is_some());

    // One that only the app remembers. Others may not have it.
    world.app.sent.lock().unwrap().push((jid(ANN_LID), "OLD".into(), text("old")));
    let ask = |from: &str, id: &str| {
        let (receipt, asks) = retry(1, from, id);
        receipt.nodes([asks])
    };
    server.send(ask(ANN_LID, "OLD"));
    let answers = [server.next().await, server.next().await];
    server.send(world.look_up(answers.iter().find(|node| node.tag == "iq").unwrap()).unwrap());
    assert_eq!(world.ann.opens(server.expect("message").await.child("enc").unwrap()), text("old"));
    for (from, id) in [("666@lid", "OLD"), ("666@lid", id), (ANN_LID, "unknown")] {
        assert_eq!(server.answer_to(ask(from, id)).await.tag, "ack");
    }

    // Not forever, whatever count the receipt claims.
    let mut resent = 0;
    for _ in 0..10 {
        server.send(ask(ANN_LID, id));
        server.send(node("call", &[("id", "end"), ("from", ANN_LID)]));
        loop {
            match world.serve(&mut server).await {
                node if node.get("id") == Some("end") => break,
                node => resent += u32::from(node.tag == "message"),
            }
        }
    }
    while let Ok(Some(node)) = timeout(Duration::from_secs(1), server.from_client.recv()).await {
        resent += u32::from(node.tag == "message");
    }
    assert_eq!(resent, 4, "five in all");
}

#[tokio::test(start_paused = true)]
async fn finds_numbers() {
    let (world, mut server) = World::online().await;
    for (kind, found) in [("in", Some(jid(ANN))), ("out", None)] {
        let answer = async {
            let question = server.next().await;
            let user = node("user", &[("jid", ANN)]).nodes([node("contact", &[("type", kind)])]);
            server.send(result_for(&question).nodes([Node::new("usync").nodes([Node::new("list").nodes([user])])]));
        };
        assert_eq!(join!(world.link.find_number("15550002222".into()), answer).0.unwrap(), found);
    }
    assert!(why(world.link.find_number("1".into()).await).contains("did not answer"));
}

// ---- staying connected ----

#[tokio::test(start_paused = true)]
async fn each_end_has_its_own_consequence() {
    let failure = |reason| node("failure", &[("reason", reason)]);
    let replaced = Node::new("stream:error").nodes([node("conflict", &[("type", "replaced")])]);
    let downgrade = Node::new("ib").nodes([Node::new("downgrade_webclient")]);
    let refused = ["402", "403", "405", "406"].map(|code| (failure(code), code));
    for (end, code) in refused.into_iter().chain([(downgrade, "411"), (replaced, "440")]) {
        let mut world = World::new(true);
        world.connection().await.send(end);
        let state = world.until(|state| state.connection == Connection::Offline).await;
        assert!(state.detail.unwrap().contains(&format!("({code})")));
        world.no_connection().await;
        world.link.wake();
        world.connection().await.welcome(800).await;
        assert_eq!(world.until(|state| state.connection == Connection::Open).await.detail, None);
    }
    // Anything else: longer and longer pauses, until a connection works.
    let mut world = World::new(true);
    let mut server = world.connection().await;
    for shortest in [1, 2, 4, 8, 16, 24, 24] {
        let start = Instant::now();
        server.send(node("stream:error", &[("code", "503")]));
        world.until(|state| state.connection == Connection::Offline).await;
        server = world.connection().await;
        let pause = start.elapsed().as_secs_f64();
        assert!(pause >= f64::from(shortest) && pause <= f64::from(shortest) * 1.25 + 0.1, "{pause} for {shortest}");
    }
    server.welcome(800).await;
    server.no_backlog().await;
    world.until(|state| state.caught_up).await;
    let start = Instant::now();
    server.drop_connection();
    let server = world.connection().await;
    assert!(start.elapsed().as_secs_f64() < 1.3);
    // `wake` cuts the pause short, and a server that never greets us is given up.
    server.send(node("stream:error", &[]));
    world.until(|state| state.connection == Connection::Offline).await;
    let start = Instant::now();
    world.link.wake();
    let silent = world.connection().await;
    assert!(start.elapsed().as_secs_f64() < 0.1);
    world.connection().await;
    assert!((30..45).contains(&silent.since.elapsed().as_secs()));
}

#[tokio::test(start_paused = true)]
async fn waits_until_a_ban_is_over() {
    let mut world = World::new(true);
    let server = world.connection().await;
    let start = Instant::now();
    server.send(node("failure", &[("reason", "402"), ("code", "101"), ("expire", "7200")]));
    world.until(|state| state.connection == Connection::Offline).await;
    // Every use of a tool wakes the client, and each login during a ban could make it worse.
    world.link.wake();
    world.no_connection().await;
    world.link.wake();
    assert!(why(world.say("x").await).contains("not connected to WhatsApp (WhatsApp banned this account until"));
    sleep(Duration::from_secs(3500)).await;
    world.connection().await.welcome(800).await;
    assert_eq!(start.elapsed().as_secs(), 7200);
    world.until(|state| state.connection == Connection::Open).await;
}

#[tokio::test(start_paused = true)]
async fn notices_a_dead_connection() {
    let (mut world, server) = World::online().await;
    sleep(Duration::from_secs(3600)).await;
    assert_eq!(world.link.state().connection, Connection::Open, "pings are answered");
    server.trouble.silent.store(true, Relaxed);
    let start = Instant::now();
    world.until(|state| state.connection == Connection::Offline).await;
    assert!((35..=70).contains(&start.elapsed().as_secs()));

    let mut server = world.connection().await;
    server.welcome(800).await;
    world.until(|state| state.connection == Connection::Open).await;
    server.trouble.stuck.store(true, Relaxed);
    let start = Instant::now();
    world.link.stop().await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(world.link.state().connection, Connection::Offline);
    assert!(why(world.say("x").await).contains("stopped"));
    world.link.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stops_quickly_while_writing_hangs() {
    let (world, server) = World::online().await;
    server.trouble.stuck.store(true, Relaxed);
    server.send(node("call", &[("id", "1"), ("from", ANN_LID)]));
    sleep(Duration::from_millis(1)).await;
    let start = Instant::now();
    world.link.stop().await;
    assert!(start.elapsed() <= Duration::from_secs(3));
    sleep(Duration::from_millis(1)).await;
    assert_eq!(world.link.state().connection, Connection::Offline);
}

#[tokio::test(start_paused = true)]
async fn a_bug_does_not_end_the_client() {
    let (mut world, server) = World::online().await;
    world.app.panics.store(true, Relaxed);
    let hello = world.ann.writes("A1", ANN_LID, &text("hello"));
    server.send(hello.clone());
    let state = world.until(|state| state.connection != Connection::Open).await;
    assert!(state.detail.unwrap().contains("something went wrong"));
    world.app.panics.store(false, Relaxed);
    let mut server = world.connection().await;
    server.welcome(800).await;
    server.answer_to(hello).await;
    assert_eq!(world.heard(), ["linked", "900000000002@lid them: hello"], "its decryption was undone");
}

#[test]
fn a_laptop_that_slept_checks_the_connection_at_once() {
    let (start, wall) = (Instant::now(), SystemTime::now());
    let seconds = Duration::from_secs;
    let mut pulse = Pulse::new(start, wall);
    assert_eq!(pulse.check(start + seconds(5), wall + seconds(5)), Beat::Fine);
    assert_eq!(pulse.check(start + seconds(10), wall + seconds(3600)), Beat::Ping);
    assert_eq!(pulse.check(start + seconds(14), wall + seconds(3604)), Beat::Fine);
    assert_eq!(pulse.check(start + seconds(15), wall + seconds(3605)), Beat::Dead);

    let mut pulse = Pulse::new(start, wall);
    assert_eq!(pulse.check(start + seconds(5), wall + seconds(900)), Beat::Ping);
    pulse.heard();
    // The clock was set back.
    assert_eq!(pulse.check(start + seconds(12), wall), Beat::Fine);
    assert_eq!(pulse.check(start + seconds(35), wall + seconds(23)), Beat::Ping);
    assert_eq!(pulse.check(start + seconds(65), wall + seconds(53)), Beat::Ping);
    assert_eq!(pulse.check(start + seconds(70), wall + seconds(58)), Beat::Dead);
}

/// Talks to the real server, as a throwaway device that is never linked.
#[tokio::test]
#[ignore = "needs the internet"]
async fn live_shows_a_qr() {
    let folder = tempfile::tempdir().unwrap();
    let link = start(&folder.path().join("keys.db"), Arc::new(App::default())).unwrap();
    let shown = async {
        while link.state().qr.is_none() {
            sleep(Duration::from_millis(50)).await;
        }
    };
    let shown = timeout(Duration::from_secs(20), shown).await.is_ok();
    let state = link.state();
    // Not the state itself: the code in it is a secret.
    assert!(shown, "no QR code: {:?} {:?}", state.connection, state.detail);
    assert_eq!(state.connection, Connection::Connecting);
    let started = std::time::Instant::now();
    link.stop().await;
    println!("a QR code of {} characters, stopped in {:?}", state.qr.unwrap().len(), started.elapsed());
    assert_eq!((link.state().connection, link.state().qr), (Connection::Offline, None));
}
