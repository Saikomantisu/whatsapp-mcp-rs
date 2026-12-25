//! Sending a message to every device of a person and of ourselves, and again to a device that could not read it.
use super::{
    Client, Reply,
    live::{ANSWER_LIMIT, Asked},
    note,
};
use crate::protocol::{
    devices::{bundles_query, devices_query, devices_reply},
    jid::Jid,
    message::{Copy, MAX_ATTEMPTS, RetryAsked, is_me, new_id, outgoing, plaintexts, read_retry, resend},
    node::Node,
    proto::Message,
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::{HashMap, VecDeque},
    slice,
    time::Duration,
};
use tokio::time::Instant;

/// How long a person's list of devices is good for.
const LIST_AGE: Duration = Duration::from_secs(300);
/// How many sent messages to remember.
const RECENT: usize = 100;
/// How many messages to keep count of.
const TALLY: usize = 1000;
/// How many messages one receipt may ask for.
const ASKED_AT_ONCE: usize = 32;

/// Which devices people have, by the address that was asked for.
pub(super) struct DeviceLists(HashMap<Jid, (Instant, Vec<Jid>)>);

impl DeviceLists {
    pub fn new() -> Self {
        Self(HashMap::new())
    }
    fn get(&self, person: &Jid) -> Option<&Vec<Jid>> {
        self.0.get(person).filter(|(since, _)| since.elapsed() < LIST_AGE).map(|(_, devices)| devices)
    }
    fn add(&mut self, person: Jid, devices: Vec<Jid>) {
        self.0.retain(|_, (since, _)| since.elapsed() < LIST_AGE);
        self.0.insert(person, (Instant::now(), devices));
    }
}

/// The last messages we sent. The app knows a message only once it has gone out, which may be too late.
pub(super) struct Recent(VecDeque<(String, Jid, Message)>);

impl Recent {
    pub fn new() -> Self {
        Self(VecDeque::new())
    }
    fn add(&mut self, id: &str, to: Jid, message: Message) {
        self.0.truncate(RECENT - 1);
        self.0.push_front((id.into(), to, message));
    }
}

/// Counts something per message and device. Forgets the oldest ones.
#[derive(Default)]
pub(super) struct Tally(VecDeque<(String, Jid, u32)>);

impl Tally {
    /// This one included.
    pub fn count(&mut self, id: &str, device: &Jid) -> u32 {
        let known = self.0.iter().position(|(message, who, _)| message == id && who == device);
        let count = known.and_then(|at| self.0.remove(at)).map_or(1, |(_, _, count)| count + 1);
        self.0.truncate(TALLY - 1);
        self.0.push_front((id.into(), device.clone(), count));
        count
    }
}

/// A message on its way out. It waits here while we ask for what is still missing.
pub(super) struct Parcel {
    id: String,
    to: Jid,
    message: Message,
    reply: Reply<String>,
    until: Instant,
    asked: Missing,
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Missing {
    Nothing,
    Devices,
    Sessions,
}

enum Step {
    Ask(Missing, Node),
    Send(Node),
}

impl Parcel {
    pub fn fail(self, error: &anyhow::Error) {
        let _ = self.reply.send(Err(anyhow!("the message was not sent: {error:#}")));
    }
}

/// Messages for one device that could not read them.
pub(super) struct Again {
    messages: Vec<(String, Message)>,
    device: Jid,
    chat: Jid,
    attempt: u32,
}

impl Client {
    pub(super) fn send(&mut self, to: &Jid, message: Message, reply: Reply<String>) {
        let to = to.bare();
        let (id, until) = (new_id(), Instant::now() + ANSWER_LIMIT);
        self.deliver(Parcel { id, to, message, reply, until, asked: Missing::Nothing }.into());
    }

    /// Goes on with the answer to what was missing.
    pub(super) fn deliver_with(&mut self, parcel: Box<Parcel>, answer: &Node) {
        if parcel.asked == Missing::Devices {
            let people = match devices_reply(answer) {
                Ok(people) => people,
                Err(error) => return parcel.fail(&error),
            };
            for person in people {
                if let Some(lid) = &person.lid
                    && self.learn(&person.jid, lid).is_err()
                {
                    note("could not save a person's other address");
                }
                self.devices.add(person.jid, person.devices);
            }
        } else {
            // Another message to the same device may have started one meanwhile.
            self.start_sessions(answer, |device| self.keys.has_session(device).is_ok_and(|has| !has));
        }
        self.deliver(parcel);
    }

    fn deliver(&mut self, mut parcel: Box<Parcel>) {
        if parcel.reply.is_closed() {
            return; // whoever wanted this has given up
        }
        match self.next_step(&parcel) {
            Ok(Step::Ask(missing, query)) => {
                parcel.asked = missing;
                let left = parcel.until.saturating_duration_since(Instant::now());
                self.live.request(query, left, Asked::Parcel(parcel));
            }
            Ok(Step::Send(node)) => {
                let Parcel { id, to, message, reply, .. } = *parcel;
                self.sent.add(&id, to, message);
                self.live.waiting.insert(id, (Instant::now() + ANSWER_LIMIT, Asked::Delivery(reply)));
                self.live.out.push(node);
            }
            Err(error) => parcel.fail(&error),
        }
    }

    fn next_step(&mut self, parcel: &Parcel) -> Result<Step> {
        let Parcel { id, to, message, asked, .. } = parcel;
        ensure!(to.is_phone() || to.is_lid(), "it can only go to one person");
        // WhatsApp refuses a message that mixes phone numbers and LIDs.
        let me = if to.is_lid() { &self.device.lid } else { &self.device.me };
        let mut people = vec![to.clone(), me.as_ref().context("our own address is unknown")?.bare()];
        people.dedup();

        let unknown: Vec<_> = people.iter().filter(|person| self.devices.get(person).is_none()).cloned().collect();
        if !unknown.is_empty() {
            ensure!(*asked < Missing::Devices, "WhatsApp could not look up the devices it should go to");
            return Ok(Step::Ask(Missing::Devices, devices_query(&unknown, &self.live.new_id())));
        }
        let this = self.device.me.as_ref().map(|me| me.device);
        let mine = |device: &Jid| is_me(device, &self.device);
        let devices = people.iter().filter_map(|person| self.devices.get(person)).flatten();
        let devices: Vec<_> = devices.filter(|device| !(mine(device) && Some(device.device) == this)).collect();

        let mut strangers = Vec::new();
        for device in &devices {
            if !self.keys.has_session(device)? {
                strangers.push((*device).clone());
            }
        }
        if !strangers.is_empty() && *asked < Missing::Sessions {
            return Ok(Step::Ask(Missing::Sessions, bundles_query(&strangers)));
        }

        let (theirs, ours) = plaintexts(to, message);
        let copies = self.keys.tx(|| {
            let seal = |device: &&Jid| self.seal(device, if mine(device) { &ours } else { &theirs });
            let copies: Vec<_> = devices.iter().filter_map(seal).collect();
            let reached = copies.iter().any(|copy| mine(to) || !mine(&copy.to));
            ensure!(reached, "none of this person's devices could be reached");
            Ok(copies)
        })?;
        Ok(Step::Send(outgoing(id, to, &copies, &self.device)))
    }

    fn seal(&self, to: &Jid, plaintext: &[u8]) -> Option<Copy> {
        let Ok((kind, ciphertext)) = self.keys.encrypt(to, plaintext) else {
            note("left out a device that has no session with us");
            return None;
        };
        Some(Copy { to: to.clone(), kind, ciphertext })
    }

    /// Starts sessions from the answer to `bundles_query`, and returns how many.
    fn start_sessions(&self, answer: &Node, wanted: impl Fn(&Jid) -> bool) -> usize {
        let users = answer.child("list").into_iter().flat_map(|list| list.all("user"));
        let started = users.filter(|user| {
            let device = user.jid("jid").filter(&wanted);
            device.is_some_and(|device| self.keys.start_session(&device, user).is_ok())
        });
        started.count()
    }

    /// The server took a message, or refused it.
    pub(super) fn accepted(&mut self, ack: &Node) {
        let Some(id) = ack.get("id") else { return };
        if !matches!(self.live.waiting.get(id), Some((_, Asked::Delivery(_)))) {
            return;
        }
        let Some((_, Asked::Delivery(reply))) = self.live.waiting.remove(id) else { return };
        let Some(code) = ack.get("error") else { return drop(reply.send(Ok(id.into()))) };
        // An outdated list of devices is a common reason.
        self.devices = DeviceLists::new();
        let code = code.parse::<u32>().unwrap_or_default();
        let hint = match code {
            463 => ", because this account may not write to this person at the moment. Trying again makes it worse",
            _ => "",
        };
        let _ = reply.send(Err(anyhow!("WhatsApp refused the message (error {code}){hint}")));
    }

    /// One address per person: the LID if we know it.
    fn canon(&self, jid: &Jid) -> Jid {
        self.keys.lid(jid).ok().flatten().unwrap_or_else(|| jid.bare())
    }

    pub(super) fn receipt(&mut self, node: &Node) {
        if let Some(asked) = read_retry(node, &self.device) {
            self.resend(node, asked);
        }
        self.acknowledge(node);
    }

    fn resend(&mut self, receipt: &Node, asked: RetryAsked) {
        let RetryAsked { ids, device, chat, attempt } = asked;
        if !chat.is_phone() && !chat.is_lid() {
            return;
        }
        let mut messages = Vec::new();
        for id in ids.into_iter().take(ASKED_AT_ONCE) {
            let Some(message) = self.find_sent(&chat, &id) else { continue };
            if self.resent.count(&id, &device) <= MAX_ATTEMPTS {
                messages.push((id, message));
            }
        }
        if messages.is_empty() {
            return;
        }
        let again = Again { messages, device, chat, attempt };
        if receipt.child("keys").is_some() && self.keys.start_session(&again.device, receipt).is_ok() {
            return self.send_again(&again);
        }
        let query = bundles_query(slice::from_ref(&again.device));
        self.live.request(query, ANSWER_LIMIT, Asked::Again(again));
    }

    /// Only what went to the chat that asks: ids are no secret.
    fn find_sent(&self, chat: &Jid, id: &str) -> Option<Message> {
        let recent = self.sent.0.iter().find(|(sent, to, _)| sent == id && self.canon(to) == self.canon(chat));
        recent.map(|(_, _, message)| message.clone()).or_else(|| self.inbox.sent_before(chat, id))
    }

    /// Goes on with the new keys of the device.
    pub(super) fn send_again_with(&mut self, again: &Again, answer: &Node) {
        // The session we have is the one that did not work.
        if self.start_sessions(answer, |device| *device == again.device) == 0 {
            return note("could not send a message again, because the device has no keys");
        }
        self.send_again(again);
    }

    fn send_again(&mut self, again: &Again) {
        let Again { messages, device, chat, attempt } = again;
        for (id, message) in messages {
            let (theirs, ours) = plaintexts(chat, message);
            let copy = self.seal(device, if is_me(device, &self.device) { &ours } else { &theirs });
            self.live.out.extend(copy.map(|copy| resend(id, chat, &copy, *attempt, &self.device)));
        }
    }
}
