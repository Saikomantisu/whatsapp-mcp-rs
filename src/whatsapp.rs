//! The WhatsApp account as the tools see it: is it linked, who is who, send a message.
use crate::{
    describe::quotable,
    protocol::{
        client::{Connection, Inbox, Link, Unconfirmed},
        jid::Jid,
        message::{Envelope, person},
        proto::{ContextInfo, Message, message::ExtendedTextMessage},
    },
    store::{Found, Incoming, Store},
};
use anyhow::{Context, Result, anyhow, bail};
use image::{ImageFormat, Luma};
use qrcode::QrCode;
use serde::Serialize;
use std::{
    fs,
    io::{Cursor, ErrorKind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{sleep, timeout};

const PATIENCE: Duration = Duration::from_secs(10);
const HOW: &str = "On the phone: WhatsApp > Settings > Linked devices > Link a device, then scan this QR. It changes about every 20 seconds.";

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    Connected { account: Option<String>, chats: i64, messages: i64 },
    NeedsLogin { how: &'static str, qr_image: PathBuf },
    Offline { detail: String },
}

pub struct Sent {
    pub jid: Jid,
    pub id: String,
}

/// The store, shared by the tools and the connection that fills it.
struct Shared(Mutex<Store>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Store> {
        // Every change is a transaction, so a panic elsewhere cannot have left it half done.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inbox for Shared {
    fn linked(&self, me: &Jid, lid: Option<&Jid>) -> Result<()> {
        self.lock().set_me(me, lid)
    }
    fn same_person(&self, a: &Jid, b: &Jid) -> Result<()> {
        self.lock().learn(a, b)
    }
    fn message(&self, envelope: &Envelope, message: &Message) -> Result<()> {
        let Envelope { from_me, id, ts, .. } = envelope;
        let Some(chat) = &envelope.one_to_one() else { return Ok(()) };
        let (sender, store) = (&person(&envelope.sender), self.lock());
        let push_name = envelope.push_name.as_deref();
        store.message(&Incoming { chat, sender, from_me: *from_me, id, ts: *ts, push_name, message })
    }
    fn sent_before(&self, chat: &Jid, id: &str) -> Option<Message> {
        self.lock().original(id, chat).ok().filter(|original| original.from_me).map(|original| original.message)
    }
}

pub struct WhatsApp {
    store: Arc<Shared>,
    link: Arc<dyn Link>,
    dir: PathBuf,
}

/// Checks again and again until it is true or time runs out.
async fn until(done: impl Fn() -> bool) {
    let waiting = async {
        while !done() {
            sleep(Duration::from_millis(250)).await;
        }
    };
    let _ = timeout(PATIENCE, waiting).await;
}

/// What to add to a list of people that stops at `limit`.
pub fn not_shown(found: usize, limit: usize) -> Option<String> {
    let more = found.checked_sub(limit).filter(|more| *more > 0)?;
    Some(format!("{more} more not shown. A longer name or number narrows it down."))
}

/// A QR code as a PNG picture.
pub fn picture(qr: &str) -> Result<Vec<u8>> {
    let mut png = Cursor::new(Vec::new());
    let pixels = QrCode::new(qr)?.render::<Luma<u8>>().min_dimensions(480, 480).build();
    pixels.write_to(&mut png, ImageFormat::Png)?;
    Ok(png.into_inner())
}

impl WhatsApp {
    /// Starts connecting in the background. `connect` is `client::start`, or a fake in tests.
    pub fn start(
        dir: &Path,
        store: Store,
        connect: impl FnOnce(&Path, Arc<dyn Inbox>) -> Result<Arc<dyn Link>>,
    ) -> Result<Arc<Self>> {
        let store = Arc::new(Shared(Mutex::new(store)));
        let link = connect(&dir.join("keys.db"), store.clone())?;
        Ok(Arc::new(Self { store, link, dir: dir.into() }))
    }
    pub async fn stop(&self) {
        self.link.stop().await;
        let _ = self.save_qr(None);
    }
    /// Never hold this across an await.
    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock()
    }
    /// The text of the QR code to scan right now.
    pub fn qr(&self) -> Option<String> {
        self.link.state().qr
    }
    fn open(&self) -> bool {
        self.link.state().connection == Connection::Open
    }

    /// Waits briefly for something useful to report: a live connection or a QR code.
    pub async fn status(&self) -> Result<Status> {
        if self.link.state().connection == Connection::Offline {
            self.link.wake();
        }
        until(|| self.open() || self.qr().is_some()).await;
        let state = self.link.state();
        self.save_qr(state.qr.as_deref())?;
        if state.connection == Connection::Open {
            let store = self.store();
            let account = store.me()?.map(|me| store.phone(&me)).transpose()?.flatten();
            return Ok(Status::Connected { account, chats: store.count_chats()?, messages: store.count_messages()? });
        }
        if state.qr.is_some() {
            return Ok(Status::NeedsLogin { how: HOW, qr_image: self.dir.join("qr.png") });
        }
        Ok(Status::Offline { detail: state.detail.unwrap_or_else(|| "connecting".into()) })
    }

    /// Keeps the current QR code on disk: the picture for people, the text for `whatsapp-mcp login`.
    fn save_qr(&self, qr: Option<&str>) -> Result<()> {
        let (text, png) = (self.dir.join("qr.txt"), self.dir.join("qr.png"));
        let Some(qr) = qr else {
            for file in [text, png] {
                fs::remove_file(file).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(e) })?;
            }
            return Ok(());
        };
        if fs::read_to_string(&text).ok().as_deref() != Some(qr) {
            fs::write(png, picture(qr)?)?;
            fs::write(text, qr)?;
        }
        Ok(())
    }

    async fn ready(&self) -> Result<()> {
        match self.status().await? {
            Status::Connected { .. } => Ok(()),
            Status::NeedsLogin { .. } => {
                bail!("WhatsApp is not linked yet. Call the status tool and have the user scan the QR code.")
            }
            Status::Offline { detail } => {
                bail!("WhatsApp is not connected ({detail}). Unless that says otherwise, try again shortly.")
            }
        }
    }

    /// Before a read: waits for messages that arrived while we were off. Returns a warning if the data may be old.
    pub async fn fresh(&self) -> Result<Option<String>> {
        let status = self.status().await?;
        let caught_up = || self.open() && self.link.state().caught_up;
        if matches!(status, Status::Connected { .. }) {
            until(caught_up).await;
        }
        if caught_up() {
            return Ok(None);
        }
        let state = match status {
            Status::Connected { .. } => {
                return Ok(Some("Still catching up, the newest messages may be missing.".into()));
            }
            Status::NeedsLogin { .. } => "needs_login",
            Status::Offline { .. } => "offline",
        };
        if state == "needs_login" && self.store().count_messages()? == 0 {
            self.ready().await?;
        }
        Ok(Some(format!("Not connected ({state}), so this may be out of date.")))
    }

    /// Name, phone number or JID to a JID. Sending needs an exact match, so a message never goes to a guess.
    pub async fn resolve(&self, who: &str, exact: bool) -> Result<Jid> {
        let who = who.trim();
        if let Ok(jid) = who.parse::<Jid>()
            && (jid.is_phone() || jid.is_lid() || jid.is_group())
        {
            return self.store().canon(&jid);
        }
        let digits: String = who.chars().filter(char::is_ascii_digit).collect();
        let (full, plus) = (format!("+{digits}"), who.starts_with('+'));
        let rest = who.strip_prefix('+').unwrap_or(who);
        let is_number =
            digits.len() >= 7 && rest.chars().all(|c| c.is_ascii_digit() || c.is_whitespace() || "()-".contains(c));
        let is_full = |one: &Found| one.phone.as_ref() == Some(&full);
        let mut found = self.store().find(who)?;
        if is_number && plus {
            found.retain(is_full);
        }
        if found.iter().any(|one| one.exact) {
            found.retain(|one| one.exact);
        }
        if let [only] = &found[..]
            && (only.exact || !exact)
        {
            return Ok(only.jid.clone());
        }
        // Without its country code, the same digits can be the number of a stranger in another country.
        if is_number && (plus || found.iter().any(is_full)) {
            return self.look_up(who, digits).await;
        }
        if found.is_empty() {
            let hint = if is_number { " For a new number, write + and the country code first." } else { "" };
            bail!("No chat or contact matches \"{who}\".{hint}");
        }
        // The name comes last and in quotes, so that a chosen one cannot look like another line of the list.
        let line = |one: &Found| format!("- {} {} {:?}", one.jid, one.phone.as_deref().unwrap_or_default(), one.name);
        let list: Vec<_> = found.iter().take(10).map(line).chain(not_shown(found.len(), 10)).collect();
        bail!("\"{who}\" is not one exact match. Ask the user which one, then pass its jid:\n{}", list.join("\n"))
    }

    async fn look_up(&self, number: &str, digits: String) -> Result<Jid> {
        let known = {
            let store = self.store();
            let jid = store.canon(&Jid::new(&digits, "s.whatsapp.net", 0))?;
            (!jid.is_phone() || store.has_chat(&jid)?).then_some(jid)
        };
        if let Some(jid) = known {
            return Ok(jid);
        }
        self.ready().await?;
        let found = self.link.find_number(digits).await?;
        let jid = found.with_context(|| format!("{number} is not on WhatsApp. Include the country code, e.g. +91…"))?;
        self.store().canon(&jid)
    }

    /// The only way a message leaves: the recipient has to be an exact match.
    pub async fn send(&self, to: &str, text: &str, reply_to: Option<&str>) -> Result<Sent> {
        self.ready().await?;
        let jid = self.resolve(to, true).await?;
        if jid.is_group() {
            bail!("{} is a group. Sending to groups does not work yet, only to one person.", self.store().name(&jid)?);
        }
        let message = self.compose(&jid, text, reply_to)?;
        let (id, unconfirmed) = match self.link.send(jid.clone(), message.clone()).await {
            Ok(id) => (id, None),
            // It may have arrived, so the chat has to show it.
            Err(error) => match error.downcast::<Unconfirmed>() {
                Ok(error) => (error.id.clone(), Some(error)),
                Err(error) => return Err(error),
            },
        };
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let sent =
            Incoming { chat: &jid, sender: &jid, from_me: true, id: &id, ts, push_name: None, message: &message };
        let store = self.store();
        // Our clock may be behind that of the server, so the time of the message does not say what was read.
        if let Err(error) = store.message(&sent).and_then(|()| store.mark_read(&jid)) {
            // It did go out: reporting a failure would make the model send it twice.
            eprintln!("could not store a sent message: {error:#}");
        }
        // Sending can bring up the person's LID, and their name is under that one then.
        let jid = store.canon(&jid).unwrap_or(jid);
        unconfirmed.map_or(Ok(Sent { jid, id }), |error| Err(anyhow!(error)))
    }

    fn compose(&self, chat: &Jid, text: &str, reply_to: Option<&str>) -> Result<Message> {
        let store = self.store();
        let timer = store.timer(chat)?;
        if reply_to.is_none() && timer.is_none() {
            return Ok(Message { conversation: Some(text.into()), ..Message::default() });
        }
        // Each message says itself when it disappears.
        let mut context = ContextInfo {
            expiration: timer.map(|(seconds, _)| seconds),
            ephemeral_setting_timestamp: timer.map(|(_, since)| since).filter(|since| *since > 0),
            ..ContextInfo::default()
        };
        if let Some(id) = reply_to {
            let original = store.original(id, chat)?;
            // The author is named the way the chat itself is addressed.
            let phone = if chat.is_lid() { None } else { store.phone_jid(&original.sender)? };
            context.stanza_id = Some(id.into());
            context.participant = Some(phone.unwrap_or(original.sender).to_string());
            context.quoted_message = Some(quotable(&original.message).into());
        }
        let body = ExtendedTextMessage { text: Some(text.into()), context_info: Some(context.into()) };
        Ok(Message { extended_text_message: Some(body.into()), ..Message::default() })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        protocol::client::State,
        store::tests::{BOSS, GROUP, LID, PN, arrive, jid, name_group, recorded, recorded_bytes, reply, seeded, text},
    };
    use anyhow::Error;
    use prost::Message as _;
    use futures_util::future::{BoxFuture, FutureExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    /// Stands in for the connection: records what is sent, and shows whatever state a test sets.
    #[derive(Default)]
    pub struct FakeLink {
        pub state: Mutex<State>,
        pub sent: Mutex<Vec<(Jid, Message)>>,
        pub woken: AtomicUsize,
        /// What the next message fails with.
        pub failure: Mutex<Option<Error>>,
        /// Happens in the middle of the next send.
        pub meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Link for FakeLink {
        fn state(&self) -> State {
            self.state.lock().unwrap().clone()
        }
        fn wake(&self) {
            self.woken.fetch_add(1, Ordering::Relaxed);
        }
        fn send(&self, to: Jid, message: Message) -> BoxFuture<'_, Result<String>> {
            if let Some(happens) = self.meanwhile.lock().unwrap().take() {
                happens();
            }
            let mut sent = self.sent.lock().unwrap();
            sent.push((to, message));
            let id = format!("S{}", sent.len() + 1); // counts from S2, like the recording of version 1
            let failure = self.failure.lock().unwrap().take();
            async { failure.map_or(Ok(id), Err) }.boxed()
        }
        fn find_number(&self, digits: String) -> BoxFuture<'_, Result<Option<Jid>>> {
            let found = (!digits.starts_with("911111")).then(|| Jid::new(&digits, "s.whatsapp.net", 0));
            async { Ok(found) }.boxed()
        }
        fn stop(&self) -> BoxFuture<'_, ()> {
            async {}.boxed()
        }
    }

    pub const ONLINE: State = State { connection: Connection::Open, qr: None, caught_up: true, detail: None };

    /// The app on a fake connection. The directory lives as long as the caller keeps it.
    pub fn app(store: Store, state: State) -> (TempDir, Arc<WhatsApp>, Arc<FakeLink>, Arc<dyn Inbox>) {
        let dir = tempfile::tempdir().unwrap();
        let link = Arc::new(FakeLink { state: Mutex::new(state), ..FakeLink::default() });
        let (mut inbox, fake) = (None, link.clone());
        let wa = WhatsApp::start(dir.path(), store, |_, given| {
            inbox = Some(given);
            Ok(fake)
        });
        (dir, wa.unwrap(), link, inbox.unwrap())
    }
    fn envelope(id: &str, chat: &str, push_name: &str) -> Envelope {
        Envelope {
            peer: false,
            id: id.into(),
            chat: jid(chat),
            sender: jid(chat).with_device(4),
            from_me: false,
            chat_alt: None,
            sender_alt: None,
            push_name: Some(push_name.into()),
            ts: 1001,
            payloads: vec![],
        }
    }
    async fn refusal<T>(result: impl Future<Output = Result<T>>) -> String {
        result.await.err().expect("this has to fail").to_string()
    }

    #[tokio::test]
    async fn sending_never_guesses_the_recipient() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        assert_eq!(wa.resolve("priya", true).await.unwrap(), jid(PN));
        assert_eq!(wa.resolve("+91 90000 00001", true).await.unwrap(), jid(PN));
        assert!(refusal(wa.send("Pri", "x", None)).await.contains("not one exact match"));
        assert!(refusal(wa.send("+91 1111111111", "x", None)).await.contains("not on WhatsApp"));
        assert!(refusal(wa.send("Nobody", "x", None)).await.contains("No chat or contact"));

        // A name the sender picked for themselves is not proof of who they are.
        inbox.message(&envelope("X1", BOSS, "Boss"), &text("hi")).unwrap();
        assert!(refusal(wa.send("Boss", "x", None)).await.contains("not one exact match"));
        assert_eq!(wa.resolve("Boss", false).await.unwrap(), jid(BOSS));
        inbox.message(&envelope("X2", BOSS, "Priya"), &text("hi")).unwrap();
        assert_eq!(wa.resolve("Priya", true).await.unwrap(), jid(PN));
        inbox.message(&envelope("X3", BOSS, "Me"), &text("hi")).unwrap();
        assert_eq!(wa.resolve("me", true).await.unwrap(), jid("919999999999@s.whatsapp.net"));

        // Two people saved under one name: both are listed.
        wa.store().save_contact(&jid(BOSS), Some("Priya"), None).unwrap();
        let refused = refusal(wa.send("Priya", "x", None)).await;
        assert!(refused.contains(PN) && refused.contains(BOSS) && !refused.contains("Work"), "{refused}");

        // The same digits without the country code belong to someone else.
        for (local, why) in [("9000000001", "not one exact match"), ("90000 00009", "country code")] {
            let refused = refusal(wa.send(local, "x", None)).await;
            assert!(refused.contains(why), "{refused}");
        }
        assert_eq!(wa.resolve("9000000001", false).await.unwrap(), jid(PN));
        assert_eq!(wa.resolve("+9000000001", false).await.unwrap(), jid("9000000001@s.whatsapp.net"));

        name_group(&wa.store(), &jid(GROUP), "Team");
        assert!(refusal(wa.send("Team", "x", None)).await.contains("Team is a group."));
        assert!(link.sent.lock().unwrap().is_empty());

        assert_eq!(wa.send(BOSS, "by jid", None).await.unwrap().jid, jid(BOSS));
        assert_eq!(*link.sent.lock().unwrap(), [(jid(BOSS), text("by jid"))]);
    }

    #[tokio::test]
    async fn what_is_sent_disappears_like_the_rest_of_the_chat() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        let sent = || link.sent.lock().unwrap().pop().unwrap().1;
        inbox.message(&envelope("B", PN, "P"), &recorded("timers", "week")).unwrap();
        wa.send("Priya", "hi", None).await.unwrap();
        assert_eq!(sent(), recorded("timers", "week"));
        wa.send("Priya", "yes", Some("B")).await.unwrap();
        let context = *sent().extended_text_message.unwrap().context_info.unwrap();
        assert_eq!((context.expiration, context.ephemeral_setting_timestamp), (Some(604_800), Some(900)));
        assert_eq!(context.stanza_id.as_deref(), Some("B"));

        wa.send(BOSS, "hi", None).await.unwrap();
        assert_eq!(sent(), text("hi"), "another chat");
        inbox.message(&envelope("C", PN, "P"), &recorded("timers", "setToOff")).unwrap();
        wa.send("Priya", "hi", None).await.unwrap();
        assert_eq!(sent(), text("hi"), "the timer was turned off");
    }

    #[tokio::test]
    async fn a_quote_keeps_what_a_phone_shows_of_the_original() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        for name in ["photo", "video", "voice", "document", "place", "contact"] {
            inbox.message(&envelope(name, PN, "P"), &recorded("quotes", name)).unwrap();
            wa.send("Priya", "ok", Some(name)).await.unwrap();
            let sent = link.sent.lock().unwrap().pop().unwrap().1;
            let quoted = sent.extended_text_message.unwrap().context_info.unwrap().quoted_message.unwrap();
            assert_eq!(quoted.encode_to_vec(), recorded_bytes("quotes", name), "{name}");
        }
    }

    #[tokio::test]
    async fn a_person_whose_lid_comes_up_while_sending_is_still_named() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        *link.meanwhile.lock().unwrap() = Some(Box::new(move || inbox.same_person(&jid(LID), &jid(PN)).unwrap()));
        let sent = wa.send("Priya", "hi", None).await.unwrap();
        assert_eq!((&sent.jid, &*wa.store().name(&sent.jid).unwrap()), (&jid(LID), "Priya"));
    }

    #[tokio::test]
    async fn a_reply_quotes_the_original_without_its_own_quote() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        inbox.message(&envelope("B", PN, "P"), &reply("or dinner", "A")).unwrap();
        wa.send("Priya", "yes", Some("B")).await.unwrap();
        let sent = link.sent.lock().unwrap().pop().unwrap().1;
        let context = *sent.extended_text_message.as_ref().unwrap().context_info.clone().unwrap();
        assert_eq!((context.stanza_id.as_deref(), context.participant.as_deref()), (Some("B"), Some(PN)));
        let quoted = context.quoted_message.unwrap().extended_text_message.unwrap();
        assert_eq!((quoted.text(), &quoted.context_info), ("or dinner", &None));

        // Only our own messages may be sent again on request, and only in their own chat.
        assert_eq!(inbox.sent_before(&jid(PN), "S2"), Some(sent));
        assert_eq!(inbox.sent_before(&jid(BOSS), "S2"), None);
        assert_eq!(inbox.sent_before(&jid(PN), "B"), None);

        arrive(&wa.store(), "Z", (BOSS, BOSS), 1, &text("x"));
        assert!(refusal(wa.send("Priya", "yes", Some("Z"))).await.contains("No message with id Z in that chat."));
    }

    #[tokio::test]
    async fn answering_marks_the_chat_as_read_even_if_our_clock_is_slow() {
        let (_dir, wa, ..) = app(seeded(), ONLINE);
        arrive(&wa.store(), "B", (PN, PN), 4_000_000_000, &text("from the future"));
        assert_eq!(wa.store().chats(None, true, 9).unwrap()[0].unread, 2);
        wa.send("Priya", "ok", None).await.unwrap();
        assert!(wa.store().chats(None, true, 9).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_message_that_may_have_gone_out_is_stored() {
        let (_dir, wa, link, inbox) = app(seeded(), ONLINE);
        *link.failure.lock().unwrap() = Some(anyhow!("the message was not sent: no keys"));
        assert!(refusal(wa.send("Priya", "never left", None)).await.contains("no keys"));
        assert_eq!(wa.store().count_messages().unwrap(), 1);

        *link.failure.lock().unwrap() = Some(anyhow!(Unconfirmed { id: "U".into(), why: "no answer" }));
        let refused = refusal(wa.send("Priya", "maybe", None)).await;
        assert!(refused.contains("unknown") && refused.contains("Do not send it again"), "{refused}");
        assert_eq!(wa.store().count_messages().unwrap(), 2);
        // Also after a restart, for a device that got the message but could not read it.
        assert_eq!(inbox.sent_before(&jid(PN), "U"), Some(text("maybe")));
    }

    #[tokio::test]
    async fn arriving_messages_connect_both_addresses_of_a_person() {
        let (_dir, wa, _, inbox) = app(seeded(), ONLINE);
        inbox.same_person(&jid(LID), &jid(PN)).unwrap();
        inbox.message(&envelope("B", LID, "P"), &text("second")).unwrap();
        assert_eq!(wa.resolve("Priya", true).await.unwrap(), jid(LID));
        assert_eq!(wa.store().count_chats().unwrap(), 1);
        inbox.linked(&jid("447000000000:2@s.whatsapp.net"), None).unwrap();
        assert_eq!(wa.store().count_messages().unwrap(), 0);
    }

    #[tokio::test]
    async fn broadcast_lists_and_hosted_businesses_belong_to_the_person() {
        let (_dir, wa, _, inbox) = app(seeded(), ONLINE);
        let list = Envelope { chat: jid("1700000000@broadcast"), sender: jid(PN), ..envelope("L", PN, "P") };
        inbox.message(&list, &text("new address")).unwrap();
        inbox.message(&Envelope { chat: jid("status@broadcast"), ..list.clone() }, &text("my day")).unwrap();
        inbox.message(&Envelope { from_me: true, id: "O".into(), ..list }, &text("mine")).unwrap();
        let hosted = Envelope { sender: jid("919000000001:99@hosted"), ..envelope("H", PN, "P") };
        inbox.message(&hosted, &text("your code")).unwrap();
        let store = wa.store();
        let got = store.messages(&crate::store::Search { limit: 9, ..Default::default() }).unwrap();
        let got: Vec<_> = got.iter().map(|m| (m.chat.as_deref().unwrap(), &*m.from, &*m.text)).collect();
        assert_eq!(got[1..], [("Priya", "Priya", "new address"), ("Priya", "Priya", "your code")]);
    }

    #[tokio::test(start_paused = true)]
    async fn status_shows_a_qr_code_until_the_phone_is_linked() {
        let qr = State { qr: Some("2@abc,def".into()), ..State::default() };
        let (dir, wa, link, _) = app(Store::open(Path::new(":memory:")).unwrap(), qr);
        let png = dir.path().join("qr.png");
        assert_eq!(wa.status().await.unwrap(), Status::NeedsLogin { how: HOW, qr_image: png.clone() });
        assert!(fs::read(&png).unwrap().starts_with(b"\x89PNG"));
        assert_eq!(fs::read_to_string(dir.path().join("qr.txt")).unwrap(), "2@abc,def");
        assert!(refusal(wa.fresh()).await.contains("not linked yet"));
        assert!(refusal(wa.send("Priya", "x", None)).await.contains("not linked yet"));

        *link.state.lock().unwrap() = ONLINE;
        assert_eq!(wa.status().await.unwrap(), Status::Connected { account: None, chats: 0, messages: 0 });
        assert!(!png.exists() && !dir.path().join("qr.txt").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn status_wakes_a_connection_that_gave_up_and_waits_for_it() {
        let gone = State { connection: Connection::Offline, detail: Some("no internet".into()), ..State::default() };
        let (_dir, wa, link, _) = app(seeded(), gone);
        assert_eq!(wa.status().await.unwrap(), Status::Offline { detail: "no internet".into() });
        assert_eq!(link.woken.load(Ordering::Relaxed), 1);
        let warning = wa.fresh().await.unwrap().unwrap();
        assert_eq!(warning, "Not connected (offline), so this may be out of date.");
        assert!(refusal(wa.send("Priya", "x", None)).await.contains("not connected (no internet)"));

        let returning = async {
            sleep(Duration::from_secs(3)).await;
            *link.state.lock().unwrap() = ONLINE;
        };
        let (status, ()) = tokio::join!(wa.status(), returning);
        assert!(matches!(status.unwrap(), Status::Connected { chats: 1, messages: 1, .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn reads_wait_for_the_backlog_or_say_that_it_is_missing() {
        let (_dir, wa, link, _) = app(seeded(), State { caught_up: false, ..ONLINE });
        assert!(wa.fresh().await.unwrap().unwrap().contains("Still catching up"));
        let catching_up = async {
            sleep(Duration::from_secs(3)).await;
            *link.state.lock().unwrap() = ONLINE;
        };
        let (warning, ()) = tokio::join!(wa.fresh(), catching_up);
        assert_eq!(warning.unwrap(), None);
    }
}
