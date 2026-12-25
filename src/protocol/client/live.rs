//! One connection, from the handshake to its end: login, linking, and answering everything that arrives.
use super::{
    Client, Command, Connection, End, ON_THE_PHONE, Reply, Unconfirmed, Wire, note,
    send::{Again, DeviceLists, Parcel},
};
use crate::protocol::{
    SERVER,
    devices::{number_query, number_reply, request},
    jid::Jid,
    keys::Device,
    message::{
        Envelope, KEYS_FROM_ATTEMPT, MAX_ATTEMPTS, Payload, ack, handled, history_received, person, read_envelope,
        retry_request, unpad,
    },
    node::Node,
    pairing,
    proto::{Message, message::protocol_message::Type::HistorySyncNotification},
    session::Undecryptable,
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashMap, VecDeque},
    mem,
    time::{Duration, SystemTime},
};
use tokio::{
    select,
    time::{Instant, sleep_until, timeout},
};

const FIRST_CODE: Duration = Duration::from_secs(60);
const NEXT_CODE: Duration = Duration::from_secs(20);
/// How long the server may take to greet us, and to answer a request.
pub(super) const ANSWER_LIMIT: Duration = Duration::from_secs(30);
/// A node that cannot be written for this long means that the network is gone.
const WRITE_LIMIT: Duration = Duration::from_secs(10);
/// After linking, the server ends the connection with a 515. If it forgets to, we do it.
const RESTART_LIMIT: Duration = Duration::from_secs(10);
/// How long the queue of missed messages has to be quiet before we ask for more.
const QUIET: Duration = Duration::from_millis(100);
const BATCH: u32 = 100;
/// One-time keys: upload this many once the server has only a few left.
const PREKEYS: u32 = 812;
const FEW_PREKEYS: u32 = 5;
const PREKEYS_AGAIN: Duration = Duration::from_secs(60);

/// What a request was about, for when its answer arrives.
pub(super) enum Asked {
    /// The answer does not matter.
    Nothing,
    PrekeyCount,
    PrekeyUpload,
    /// Not a request: a pause after a failed upload.
    PrekeysLater,
    Number(Reply<Option<Jid>>),
    /// The devices or keys that a message still needs.
    Parcel(Box<Parcel>),
    /// The keys of a device that asked for messages again.
    Again(Again),
    /// The server's word that it took a message. The only one that is answered with an `<ack>`.
    Delivery(Reply<String>),
}

pub(super) struct Live {
    /// Sent as soon as the present event is handled.
    pub out: Vec<Node>,
    /// By id, with the time to stop waiting.
    pub waiting: HashMap<String, (Instant, Asked)>,
    prefix: u32,
    requests: u32,
    /// The code on screen, and the ones to show after it.
    code: Option<Vec<u8>>,
    codes: VecDeque<Vec<u8>>,
    /// When the code on screen runs out, or when the server has taken too long to greet or restart us.
    limit: Option<Instant>,
    /// Between the start and the end of the queue of missed messages.
    catching_up: bool,
    next_batch: Option<Instant>,
    pulse: Pulse,
}

impl Live {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            out: Vec::new(),
            waiting: HashMap::new(),
            prefix: rand::random(),
            requests: 0,
            code: None,
            codes: VecDeque::new(),
            limit: Some(now + ANSWER_LIMIT),
            catching_up: false,
            next_batch: None,
            pulse: Pulse::new(now, SystemTime::now()),
        }
    }

    pub fn new_id(&mut self) -> String {
        self.requests = self.requests.wrapping_add(1);
        format!("{}.{}-{}", self.prefix >> 16, self.prefix & 0xffff, self.requests)
    }

    pub fn request(&mut self, node: Node, limit: Duration, asked: Asked) {
        let id = self.new_id();
        self.out.push(node.attr("id", &id));
        self.waiting.insert(id, (Instant::now() + limit, asked));
    }

    fn next_event(&self) -> Instant {
        let answers = self.waiting.values().map(|(until, _)| *until).min();
        [answers, self.limit, self.next_batch].into_iter().flatten().fold(self.pulse.next(), Instant::min)
    }
}

/// Notices a dead connection: something has to arrive within a time after each ping.
pub(super) struct Pulse {
    looked: (Instant, SystemTime),
    ping_at: Instant,
    /// Set by a ping, cleared by anything that arrives.
    dead_at: Option<Instant>,
}

#[derive(Debug, PartialEq)]
pub(super) enum Beat {
    Fine,
    Ping,
    Dead,
}

impl Pulse {
    const LOOK: Duration = Duration::from_secs(5);
    const PING: Duration = Duration::from_secs(30);
    const PATIENCE: Duration = Duration::from_secs(35);
    const PATIENCE_AFTER_SLEEP: Duration = Duration::from_secs(5);

    pub fn new(now: Instant, wall: SystemTime) -> Self {
        Self { looked: (now, wall), ping_at: now + Self::PING, dead_at: None }
    }

    fn next(&self) -> Instant {
        let look = self.looked.0 + Self::LOOK;
        self.dead_at.map_or(look, |dead| dead.min(look))
    }

    pub fn check(&mut self, now: Instant, wall: SystemTime) -> Beat {
        // `Instant` stands still while a laptop sleeps and the clock on the wall does not. Setting that clock looks
        // the same, but then the server answers the ping.
        let passed = wall.duration_since(self.looked.1).unwrap_or_default();
        let slept = passed.saturating_sub(now - self.looked.0) > 2 * Self::LOOK;
        self.looked = (now, wall);
        if slept {
            self.dead_at = Some(now + Self::PATIENCE_AFTER_SLEEP);
        } else if self.dead_at.is_some_and(|dead| dead <= now) {
            return Beat::Dead;
        } else if now < self.ping_at {
            return Beat::Fine;
        }
        self.dead_at.get_or_insert(now + Self::PATIENCE);
        self.ping_at = now + Self::PING;
        Beat::Ping
    }

    pub fn heard(&mut self) {
        self.dead_at = None;
    }
}

impl Client {
    pub(super) async fn talk(&mut self, wire: &mut impl Wire) -> End {
        loop {
            for node in mem::take(&mut self.live.out) {
                if !matches!(timeout(WRITE_LIMIT, wire.send(&node)).await, Ok(Ok(()))) {
                    return End::Lost("lost the connection to WhatsApp".into());
                }
            }
            let next = self.live.next_event();
            let done = select! {
                node = wire.recv() => match node {
                    Ok(Some(node)) => self.receive(&node),
                    Ok(None) => Err(End::Lost("WhatsApp closed the connection".into())),
                    Err(error) => Err(End::Lost(format!("{error:#}"))),
                },
                command = self.commands.recv() => self.obey(command),
                () = sleep_until(next) => self.tick(),
            };
            if let Err(end) = done {
                return end;
            }
        }
    }

    fn obey(&mut self, command: Option<Command>) -> Result<(), End> {
        match command {
            None | Some(Command::Stop) => return Err(End::Stop),
            Some(Command::Wake) => {}
            Some(command) if self.state.borrow().connection != Connection::Open => self.refuse(command),
            Some(Command::Send(to, message, reply)) => self.send(&to, *message, reply),
            Some(Command::FindNumber(digits, reply)) => {
                let query = number_query(&digits, &self.live.new_id());
                self.live.request(query, ANSWER_LIMIT, Asked::Number(reply));
            }
        }
        Ok(())
    }

    fn tick(&mut self) -> Result<(), End> {
        let now = Instant::now();
        if self.live.next_batch.is_some_and(|at| at <= now) {
            self.ask_for_batch();
        }
        if self.live.limit.is_some_and(|limit| limit <= now) {
            if self.live.code.is_none() {
                return Err(End::Lost("WhatsApp did not answer in time".into()));
            }
            self.next_code(NEXT_CODE)?;
        }
        let late: Vec<_> = self.live.waiting.extract_if(|_, (until, _)| *until <= now).collect();
        for (id, (_, asked)) in late {
            match asked {
                Asked::PrekeysLater => self.count_prekeys(),
                Asked::PrekeyCount | Asked::PrekeyUpload => self.prekeys_later(),
                asked => fail(id, asked, "WhatsApp did not answer in time"),
            }
        }
        match self.live.pulse.check(now, SystemTime::now()) {
            Beat::Fine => {}
            Beat::Dead => return Err(End::Lost("the connection to WhatsApp went silent".into())),
            Beat::Ping => {
                let ping = request("w:p", "get").nodes([Node::new("ping")]);
                self.live.request(ping, ANSWER_LIMIT, Asked::Nothing);
            }
        }
        Ok(())
    }

    /// Nothing that was asked will be answered any more.
    pub(super) fn drop_requests(&mut self) {
        for (id, (_, asked)) in mem::take(&mut self.live.waiting) {
            fail(id, asked, "the connection to WhatsApp was lost");
        }
    }

    fn receive(&mut self, node: &Node) -> Result<(), End> {
        self.live.pulse.heard();
        if self.live.catching_up && node.get("offline").is_some() {
            self.live.next_batch = Some(Instant::now() + QUIET);
        }
        match node.tag.as_str() {
            "message" | "status" => return self.message(node),
            "iq" => return self.iq(node),
            "ib" => return self.info(node),
            "notification" => return self.notification(node),
            "success" => return self.welcomed(node),
            "failure" | "stream:error" => return Err(self.ended(node)),
            "receipt" => self.receipt(node),
            "ack" if node.get("class") == Some("message") => self.accepted(node),
            // The server delivers nothing more until these are answered.
            "call" => self.acknowledge(node),
            "ack" | "presence" | "chatstate" => {}
            tag => note(&format!("ignored a <{}>", tag.escape_debug())),
        }
        Ok(())
    }

    pub(super) fn acknowledge(&mut self, node: &Node) {
        if node.get("id").is_some() && node.get("from").is_some() {
            self.live.out.push(ack(node, &self.device));
        }
    }

    /// Changes our own data, here and in the file.
    fn save(&mut self, change: impl FnOnce(&mut Device)) -> Result<()> {
        let mut device = self.device.clone();
        change(&mut device);
        self.keys.save_device(&device)?;
        self.device = device;
        Ok(())
    }
}

/// Requests and their answers.
impl Client {
    fn iq(&mut self, iq: &Node) -> Result<(), End> {
        if matches!(iq.get("type"), Some("result" | "error")) {
            return self.answer(iq);
        }
        let new = self.device.me.is_none();
        if let Some(offer) = iq.child("pair-device").filter(|_| new) {
            self.live.out.push(result(iq));
            self.live.codes = offer.all("ref").map(|code| code.data().into()).collect();
            return self.next_code(FIRST_CODE);
        }
        if iq.child("pair-success").is_some() && new {
            return self.paired(iq);
        }
        if iq.get("type") == Some("get") && (iq.get("xmlns") == Some("urn:xmpp:ping") || iq.child("ping").is_some()) {
            self.live.out.push(result(iq));
        } else {
            note("ignored an unexpected <iq>");
        }
        Ok(())
    }

    fn answer(&mut self, iq: &Node) -> Result<(), End> {
        let Some(id) = iq.get("id") else { return Ok(()) };
        if matches!(self.live.waiting.get(id), Some((_, Asked::Delivery(_)))) {
            return Ok(());
        }
        let Some((_, asked)) = self.live.waiting.remove(id) else { return Ok(()) };
        match asked {
            Asked::PrekeyCount => {
                let count = iq.child("count").and_then(|count| count.get("value")?.parse::<u32>().ok());
                match count {
                    Some(count) if count > FEW_PREKEYS => {}
                    Some(_) => self.upload_prekeys()?,
                    None => self.prekeys_later(),
                }
            }
            Asked::PrekeyUpload if iq.get("type") == Some("result") => self.keys.prekeys_uploaded()?,
            Asked::PrekeyUpload => self.prekeys_later(),
            Asked::Number(reply) => drop(reply.send(number_reply(iq))),
            Asked::Parcel(parcel) => self.deliver_with(parcel, iq),
            Asked::Again(again) => self.send_again_with(&again, iq),
            Asked::Nothing | Asked::PrekeysLater | Asked::Delivery(_) => {}
        }
        Ok(())
    }

    fn count_prekeys(&mut self) {
        let count = request("encrypt", "get").nodes([Node::new("count")]);
        self.live.request(count, ANSWER_LIMIT, Asked::PrekeyCount);
    }

    fn upload_prekeys(&mut self) -> Result<()> {
        if self.live.waiting.values().any(|(_, asked)| matches!(asked, Asked::PrekeyUpload)) {
            return Ok(());
        }
        let upload = request("encrypt", "set").nodes(self.keys.prekey_upload(PREKEYS)?);
        self.live.request(upload, ANSWER_LIMIT, Asked::PrekeyUpload);
        Ok(())
    }

    /// Without keys on the server nobody new can write to us, so keep trying.
    fn prekeys_later(&mut self) {
        note("WhatsApp did not take our one-time keys, trying again in a minute");
        let id = self.live.new_id();
        self.live.waiting.insert(id, (Instant::now() + PREKEYS_AGAIN, Asked::PrekeysLater));
    }
}

/// Linking and logging in.
impl Client {
    fn next_code(&mut self, time: Duration) -> Result<(), End> {
        self.live.code = self.live.codes.pop_front();
        if self.live.code.is_none() {
            let detail = "no one scanned a QR code in time, ask again to get a new one";
            return Err(End::GiveUp(detail.into()));
        }
        self.live.limit = Some(Instant::now() + time);
        self.show_code();
        Ok(())
    }

    fn show_code(&self) {
        let qr = self.live.code.as_ref().map(|code| pairing::qr_text(code, &self.device));
        self.state.send_modify(|state| (state.qr, state.detail) = (qr, None));
    }

    fn paired(&mut self, success: &Node) -> Result<(), End> {
        let mut device = self.device.clone();
        let reply = match pairing::finish(success, &mut device) {
            Ok(reply) => reply,
            Err(error) => return Err(End::Lost(format!("linking failed: {error:#}"))),
        };
        self.save(|saved| *saved = device)?;
        self.live.out.push(reply);
        (self.live.code, self.live.limit) = (None, Some(Instant::now() + RESTART_LIMIT));
        self.attempt = 0;
        self.show_code();
        Ok(())
    }

    fn welcomed(&mut self, success: &Node) -> Result<(), End> {
        let Some(me) = self.device.me.clone() else { return Ok(()) };
        let lid = success.jid("lid").filter(Jid::is_lid).map(|lid| lid.with_device(me.device));
        if lid.is_some() && lid != self.device.lid {
            self.save(|device| device.lid = lid)?;
        }
        self.inbox.linked(&me, self.device.lid.as_ref())?;
        if let Some(lid) = self.device.lid.clone() {
            self.learn(&me, &lid)?;
        }
        self.count_prekeys();
        self.live.request(request("passive", "set").nodes([Node::new("active")]), ANSWER_LIMIT, Asked::Nothing);
        // As "available", we would silence the notifications on the user's phone.
        self.live.out.push(Node::new("presence").attr("type", "unavailable"));
        self.live.limit = None;
        self.state.send_modify(|state| (state.connection, state.detail) = (Connection::Open, None));
        Ok(())
    }

    fn ended(&self, node: &Node) -> End {
        let code = |name| node.get(name).and_then(|code| code.parse::<u32>().ok()).unwrap_or_default();
        let reason = match node.child("conflict") {
            Some(conflict) if conflict.get("type") == Some("replaced") => 440,
            Some(_) => 401,
            None if node.tag == "failure" => code("reason"),
            None => code("code"),
        };
        match code("expire") {
            left @ 1.. if reason == 402 => End::Banned(Duration::from_secs(left.into())),
            _ => self.end(reason),
        }
    }

    fn end(&self, code: u32) -> End {
        End::GiveUp(match code {
            515 => return End::Restart,
            401 | 516 if self.device.me.is_some() => return End::LoggedOut,
            402 => format!("WhatsApp banned this account for a while (402), {ON_THE_PHONE}"),
            403 => format!("WhatsApp refuses this account (403), {ON_THE_PHONE}"),
            405 => "WhatsApp no longer accepts this version (405), whatsapp-mcp needs an update".into(),
            406 => format!("WhatsApp banned this account (406), {ON_THE_PHONE}"),
            411 => "WhatsApp says this account cannot have linked devices (411)".into(),
            440 => "another program took over this linked device (440)".into(),
            code => return End::Lost(format!("WhatsApp ended the connection ({code})")),
        })
    }

    fn info(&mut self, info: &Node) -> Result<(), End> {
        for child in info.children() {
            match child.tag.as_str() {
                "edge_routing" => {
                    let routing = child.child("routing_info").map(|routing| routing.data().to_vec());
                    if routing.is_some() && routing != self.device.routing {
                        self.save(|device| device.routing = routing)?;
                    }
                }
                "offline_preview" => {
                    self.live.catching_up = true;
                    self.ask_for_batch();
                }
                "offline" => {
                    (self.live.catching_up, self.live.next_batch) = (false, None);
                    // Only now is it clear that this connection works. A message that we can never save would
                    // otherwise make us reconnect every second.
                    self.attempt = 0;
                    self.state.send_modify(|state| state.caught_up = true);
                }
                "downgrade_webclient" => return Err(self.end(411)),
                _ => {}
            }
        }
        Ok(())
    }

    fn ask_for_batch(&mut self) {
        self.live.next_batch = None;
        self.live.out.push(Node::new("ib").nodes([Node::new("offline_batch").attr("count", BATCH)]));
    }

    fn notification(&mut self, node: &Node) -> Result<(), End> {
        let has = |tag| node.child(tag).is_some();
        match node.get("type") {
            // All of them, because we may know this person only by their other address.
            Some("devices") => self.devices = DeviceLists::default(),
            Some("encrypt") if node.get("from") == Some(SERVER) && has("count") => self.upload_prekeys()?,
            // The code on screen stops working. The same one with a new secret is good again.
            Some("companion_reg_refresh")
                if self.device.me.is_none() && (has("companion_reg_refresh") || has("pair-device-rotate-qr")) =>
            {
                self.save(|device| device.adv_secret = rand::random())?;
                self.show_code();
            }
            _ => {}
        }
        self.acknowledge(node);
        Ok(())
    }
}

/// Receiving messages.
impl Client {
    fn message(&mut self, node: &Node) -> Result<(), End> {
        let Ok(envelope) = read_envelope(node, &self.device) else {
            note(&format!("refused a <{}> that makes no sense", node.tag));
            self.acknowledge(node);
            return Ok(());
        };
        for (known, other) in [(&envelope.chat, &envelope.chat_alt), (&envelope.sender, &envelope.sender_alt)] {
            if let Some(other) = other {
                self.learn(known, other)?;
            }
        }
        match self.read(&envelope) {
            Ok(history_notice) => {
                if envelope.payloads.iter().all(|payload| payload.kind.is_none()) {
                    self.unreadable(node, &envelope)?;
                }
                self.live.out.extend(handled(node, &envelope, &self.device));
                self.live.out.extend(history_notice.then(|| history_received(&envelope)));
            }
            Err(error) if error.downcast_ref::<Undecryptable>().is_some() => {
                let attempt = self.asked.count(&envelope.id, &envelope.sender);
                if attempt > MAX_ATTEMPTS {
                    self.unreadable(node, &envelope)?;
                }
                let with_keys = (KEYS_FROM_ATTEMPT..=MAX_ATTEMPTS).contains(&attempt);
                let keys = with_keys.then(|| self.keys.retry_keys()).transpose()?;
                self.live.out.extend(retry_request(node, attempt, &self.device, keys));
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Hands over an empty message, which is shown as one we cannot read. It is about to be acknowledged, and will
    /// not come again.
    fn unreadable(&self, node: &Node, envelope: &Envelope) -> Result<()> {
        // The sender marks what is no message of its own, such as a reaction.
        let hidden = node.children().iter().any(|part| part.get("decrypt-fail") == Some("hide"));
        if hidden || envelope.peer || envelope.one_to_one().is_none() {
            return Ok(());
        }
        self.inbox.message(envelope, &Message::default())
    }

    /// Decrypts a message and hands it over in one step: when the app cannot save it, it was never decrypted.
    /// True for a notice about old messages, which our phone wants to have confirmed.
    fn read(&self, envelope: &Envelope) -> Result<bool> {
        let chat = envelope.one_to_one().is_some();
        self.keys.tx(|| {
            let mut history_notice = false;
            for Payload { kind, ciphertext } in &envelope.payloads {
                let Some(kind) = kind else { continue };
                let plaintext = match self.keys.decrypt(&envelope.sender, *kind, ciphertext) {
                    Ok(plaintext) => plaintext,
                    Err(error) => match error.downcast_ref() {
                        Some(Undecryptable::Duplicate) => continue,
                        // We could not show a group message anyway.
                        Some(Undecryptable::Retry) if !chat => continue,
                        _ => return Err(error),
                    },
                };
                // It would not get better by being sent again. An empty message is shown as one we cannot read.
                let message = unpad(&plaintext).unwrap_or_default();
                if envelope.peer {
                    let kind = message.protocol_message.and_then(|message| message.r#type);
                    history_notice |= kind == Some(HistorySyncNotification.into());
                } else if chat {
                    self.inbox.message(envelope, &message)?;
                }
            }
            Ok(history_notice)
        })
    }

    /// Remembers that two addresses are one person. Anything but a phone number and a LID is ignored.
    pub(super) fn learn(&self, a: &Jid, b: &Jid) -> Result<()> {
        let (a, b) = (person(a), person(b));
        let (phone, lid) = if a.is_lid() { (b, a) } else { (a, b) };
        if !phone.is_phone() || !lid.is_lid() {
            return Ok(());
        }
        self.inbox.same_person(&phone, &lid)?;
        if self.keys.lid(&phone)?.as_ref() != Some(&lid) {
            self.keys.move_sessions(&phone, &lid)?;
        }
        Ok(())
    }
}

/// Tells whoever is waiting for the answer.
fn fail(id: String, asked: Asked, why: &'static str) {
    match asked {
        Asked::Number(reply) => drop(reply.send(Err(anyhow!("{why}")))),
        Asked::Parcel(parcel) => parcel.fail(&anyhow!("{why}")),
        Asked::Delivery(reply) => drop(reply.send(Err(anyhow!(Unconfirmed { id, why })))),
        Asked::Nothing | Asked::PrekeyCount | Asked::PrekeyUpload | Asked::PrekeysLater | Asked::Again(_) => {}
    }
}

fn result(iq: &Node) -> Node {
    let answer = Node::new("iq").attr("to", iq.get("from").unwrap_or(SERVER)).attr("type", "result");
    match iq.get("id") {
        Some(id) => answer.attr("id", id),
        None => answer,
    }
}
