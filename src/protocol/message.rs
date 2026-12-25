//! `<message>`, `<receipt>` and `<ack>`: what they mean and how to answer them.
use super::{
    jid::Jid,
    keys::Device,
    node::{Content, Node},
    proto,
    session::Kind,
};
use anyhow::{Context, Result, bail, ensure};
use prost::Message as _;

/// How often to ask for one message before giving up. WhatsApp stops answering after that as well.
pub const MAX_ATTEMPTS: u32 = 5;
/// From this attempt on, a retry request carries our keys, so the sender can start a new session.
pub const KEYS_FROM_ATTEMPT: u32 = 2;
/// The error code for "this could not be parsed".
const PARSING_ERROR: u32 = 487;

/// The envelope of an incoming `<message>` or `<status>`.
#[derive(Clone, Debug, PartialEq)]
pub struct Envelope {
    pub id: String,
    /// The chat, without device part. For our own messages from another device: the person we wrote to.
    pub chat: Jid,
    /// Who sent it, with device part: the address its encryption session belongs to.
    pub sender: Jid,
    pub from_me: bool,
    /// Housekeeping between our own devices, such as history notices and key shares. Never part of a chat.
    pub peer: bool,
    /// The same person's other address (phone number or LID), when the server gave it. Without device part.
    pub chat_alt: Option<Jid>,
    pub sender_alt: Option<Jid>,
    pub push_name: Option<String>,
    pub ts: u64,
    /// Delivered late because we were offline.
    pub offline: bool,
    /// Empty when the server withheld the message from linked devices (`<unavailable>`).
    pub payloads: Vec<Payload>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Payload {
    /// None for kinds we cannot read yet, such as group messages (`skmsg`).
    pub kind: Option<Kind>,
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// The person whose chat this belongs in. None for groups, channels and status posts.
    pub fn one_to_one(&self) -> Option<Jid> {
        // What someone sends to a broadcast list looks to each recipient like a message to them alone.
        let from_list = self.chat.server == "broadcast" && self.chat.user != "status" && !self.from_me;
        let chat = if from_list { person(&self.sender) } else { self.chat.clone() };
        (chat.is_phone() || chat.is_lid()).then_some(chat)
    }
}

/// Fails on anything that does not say clearly which chat it belongs to. Answer those with `ack`.
pub fn read_envelope(message: &Node, device: &Device) -> Result<Envelope> {
    let id = message.need("id")?;
    ensure!(!id.is_empty(), "message without an id");
    let from = address(message, "from")?.context("message without a sender")?;
    let peer = message.get("category") == Some("peer");
    let chat = person(&from);

    let (sender, chat, chat_alt) = if is_person(&chat) {
        let from_me = is_me(&from, device);
        match address(message, "recipient")?.map(|recipient| person(&recipient)) {
            Some(to) if from_me => {
                ensure!(is_person(&to), "our own message went to an unknown kind of address");
                let alt = other_address(message, &to, ["peer_recipient", "recipient"], device);
                (from, to, alt)
            }
            // Someone who mentions a bot in our chat names the bot here. The chat is still with them.
            Some(to) if to.server != "bot" => bail!("message for someone else, but not from us"),
            _ => {
                let alt = other_address(message, &chat, ["participant", "sender"], device);
                (from, chat, alt)
            }
        }
    } else if chat.is_group() || chat.server == "broadcast" {
        let sender = address(message, "participant")?.context("group message without a sender")?;
        ensure!(is_person(&person(&sender)), "group message from an unknown kind of address");
        (sender, chat, None)
    } else if chat.server == "newsletter" {
        (from, chat, None)
    } else {
        bail!("message from an unknown kind of address");
    };

    let from_me = is_me(&sender, device);
    ensure!(from_me || !peer, "housekeeping message that is not from our own account");
    Ok(Envelope {
        id: id.into(),
        from_me,
        peer,
        chat_alt,
        sender_alt: other_address(message, &person(&sender), ["participant", "sender"], device),
        push_name: message.get("notify").map(Into::into),
        ts: message.need("t")?.parse().context("message with a bad time")?,
        offline: message.get("offline").is_some(),
        payloads: message.all("enc").filter(|enc| !enc.data().is_empty()).map(payload).collect(),
        chat,
        sender,
    })
}

fn payload(enc: &Node) -> Payload {
    let kind = match enc.get("type") {
        Some("pkmsg") => Some(Kind::PreKey),
        Some("msg") => Some(Kind::Message),
        _ => None,
    };
    Payload { kind, ciphertext: enc.data().into() }
}

/// Like `Node::jid`, but a malformed address is an error instead of counting as absent.
fn address(node: &Node, key: &str) -> Result<Option<Jid>> {
    node.get(key).map(str::parse).transpose()
}

/// The person behind a device. Businesses hosted by Meta have a device on servers of its own.
pub fn person(jid: &Jid) -> Jid {
    let jid = jid.bare();
    match jid.server.as_str() {
        "hosted" => Jid::new(&jid.user, "s.whatsapp.net", 0),
        "hosted.lid" => Jid::new(&jid.user, "lid", 0),
        _ => jid,
    }
}

fn is_person(jid: &Jid) -> bool {
    jid.is_phone() || jid.is_lid() || jid.server == "bot"
}

/// Compares the server too: a phone number can have the same digits as someone else's LID.
pub(super) fn is_me(jid: &Jid, device: &Device) -> bool {
    let jid = person(jid);
    [&device.me, &device.lid].into_iter().flatten().any(|me| person(me) == jid)
}

/// The other address of a person: from our own data for ourselves, otherwise from `<name>_pn` or `<name>_lid`.
fn other_address(message: &Node, jid: &Jid, names: [&str; 2], device: &Device) -> Option<Jid> {
    if is_me(jid, device) {
        return if jid.is_lid() { &device.me } else { &device.lid }.as_ref().map(person);
    }
    let (suffix, wanted) = match jid.server.as_str() {
        "lid" => ("pn", "s.whatsapp.net"),
        "s.whatsapp.net" => ("lid", "lid"),
        _ => return None,
    };
    let other = person(&names.iter().find_map(|name| message.jid(&format!("{name}_{suffix}")))?);
    // Believing a wrong pair would merge two people's chats.
    (other.server == wanted && !is_me(&other, device)).then_some(other)
}

/// Turns decrypted bytes into a message: removes the padding, and the wrapper around our own messages.
pub fn unpad(plaintext: &[u8]) -> Result<proto::Message> {
    let padding = usize::from(*plaintext.last().context("empty message")?);
    let end = plaintext.len().checked_sub(padding).context("message with bad padding")?;
    let mut message = proto::Message::decode(&plaintext[..end])?;
    let Some(inner) = message.device_sent_message.as_mut().and_then(|sent| sent.message.take()) else {
        return Ok(message);
    };
    let mut inner = *inner;
    if let Some(outer) = message.message_context_info {
        let context = inner.message_context_info.get_or_insert_with(Default::default);
        context.device_list_metadata = context.device_list_metadata.take().or(outer.device_list_metadata);
        context.device_list_metadata_version =
            context.device_list_metadata_version.or(outer.device_list_metadata_version);
        context.message_secret = context.message_secret.take().or(outer.message_secret);
    }
    Ok(inner)
}

/// One device's encrypted copy of an outgoing message.
pub struct Copy {
    pub to: Jid,
    pub kind: Kind,
    pub ciphertext: Vec<u8>,
}

/// The padded plaintexts for an outgoing message: for the recipient's devices, and for our own other devices.
pub fn plaintexts(to: &Jid, message: &proto::Message) -> (Vec<u8>, Vec<u8>) {
    let sent = proto::message::DeviceSentMessage {
        destination_jid: Some(to.bare().to_string()),
        message: Some(Box::new(message.clone())),
        phash: None,
    };
    let ours = proto::Message {
        device_sent_message: Some(Box::new(sent)),
        message_context_info: message.message_context_info.clone(),
        ..Default::default()
    };
    (pad(message), pad(&ours))
}

fn pad(message: &proto::Message) -> Vec<u8> {
    let mut bytes = message.encode_to_vec();
    let padding = rand::random_range(1..=16u8);
    bytes.resize(bytes.len() + usize::from(padding), padding);
    bytes
}

/// The `<message>` to send. Includes our device identity when any copy starts a session.
/// `to` and every copy must use the same kind of address (all LID or all phone number), or the server refuses it.
// shortcut: always `type="text"`, take the type from the message once we send media, reactions or polls.
pub fn outgoing(id: &str, to: &Jid, copies: &[Copy], device: &Device) -> Node {
    let participants: Vec<_> =
        copies.iter().map(|copy| Node::new("to").attr("jid", &copy.to).nodes([encrypted(copy)])).collect();
    let mut content = vec![Node::new("participants").nodes(participants)];
    if copies.iter().any(|copy| copy.kind == Kind::PreKey) {
        content.push(identity(device));
    }
    Node::new("message").attr("id", id).attr("to", to.bare()).attr("type", "text").nodes(content)
}

/// The same message again, for the one device that asked for it. A normal fan-out would be refused here.
pub fn resend(id: &str, chat: &Jid, copy: &Copy, attempt: u32, device: &Device) -> Node {
    let mut content = vec![encrypted(copy).attr("count", attempt)];
    if copy.kind == Kind::PreKey {
        content.push(identity(device));
    }
    let node = Node::new("message").attr("id", id).attr("to", &copy.to).attr("type", "text");
    let node = node.attr("device_fanout", "false").nodes(content);
    // Our own devices need to be told which chat it belongs to.
    if is_me(&copy.to, device) { node.attr("recipient", chat.bare()) } else { node }
}

fn encrypted(copy: &Copy) -> Node {
    Node::new("enc").attr("v", "2").attr("type", copy.kind.as_str()).bytes(copy.ciphertext.clone())
}

fn identity(device: &Device) -> Node {
    Node::new("device-identity").bytes(device.account.clone())
}

/// A new message id of the kind WhatsApp Web makes.
pub fn new_id() -> String {
    // WhatsApp Web hashes the time, its address and random bytes. Random bytes alone look exactly the same.
    let random: [u8; 9] = rand::random();
    random.iter().fold("3EB0".into(), |id, byte| format!("{id}{byte:02X}"))
}

/// What to send back once a message was handled (stored, or deliberately ignored).
///
/// A receipt is the whole answer. WhatsApp has banned accounts that sent an `<ack>` as well, so that is only for
/// messages that came without content and for channels.
pub fn handled(message: &Node, envelope: &Envelope, device: &Device) -> Vec<Node> {
    let withheld = envelope.payloads.is_empty() && !envelope.peer;
    if withheld || envelope.chat.server == "newsletter" {
        return vec![ack(message, device)];
    }
    let shared = !is_person(&envelope.chat);
    let kind = match envelope {
        Envelope { peer: true, .. } => "peer_msg",
        Envelope { from_me: true, .. } => "sender",
        // The device got it, but nobody is looking at it. The sender sees no ticks from us.
        _ => "inactive",
    };
    let mut receipt = copy_attrs(Node::new("receipt"), message, &[("id", "id"), ("from", "to")]).attr("type", kind);
    if shared {
        receipt = receipt.attr("participant", &envelope.sender);
    } else if kind == "sender" {
        receipt = receipt.attr("recipient", message.jid("recipient").map_or(envelope.chat.clone(), |jid| jid.bare()));
    }
    vec![status_class(receipt, message)]
}

/// Tells our phone that a history notice arrived, in addition to `handled`. Without it the phone may keep sending it.
pub fn history_received(envelope: &Envelope) -> Node {
    Node::new("receipt").attr("id", &envelope.id).attr("to", &envelope.chat).attr("type", "hist_sync")
}

/// Asks the sender to encrypt a message again. `keys` comes from `Keys::retry_keys`, on the attempts that need it.
/// The receipt is the whole answer. Past the last attempt it gives up with an `<ack>`, or the server would never stop.
pub fn retry_request(message: &Node, attempt: u32, device: &Device, keys: Option<Node>) -> Vec<Node> {
    if attempt > MAX_ATTEMPTS {
        return vec![ack(message, device)];
    }
    let retry = Node::new("retry").attr("v", "1").attr("count", attempt);
    let retry = copy_attrs(retry, message, &[("id", "id"), ("t", "t")]);
    let mut content = vec![retry, Node::new("registration").bytes(device.registration_id.to_be_bytes())];
    if let Some(mut keys) = keys {
        if keys.child("device-identity").is_none()
            && let Content::Nodes(nodes) = &mut keys.content
        {
            nodes.push(identity(device));
        }
        content.push(keys);
    }
    let copied = [("id", "id"), ("from", "to"), ("recipient", "recipient"), ("participant", "participant")];
    let mut receipt = copy_attrs(Node::new("receipt").attr("type", "retry"), message, &copied);
    if message.get("category") == Some("peer") {
        receipt = receipt.attr("category", "peer");
    }
    vec![status_class(receipt, message).nodes(content)]
}

/// Receipts for status posts are marked as such.
fn status_class(receipt: Node, message: &Node) -> Node {
    let group_status = message.child("meta").is_some_and(|meta| meta.get("is_group_status") == Some("true"));
    if message.tag == "status" || message.get("from") == Some("status@broadcast") || group_status {
        receipt.attr("class", "status")
    } else {
        receipt
    }
}

/// Copies the attributes that are there, as `(name there, name here)`.
fn copy_attrs(to: Node, from: &Node, names: &[(&str, &str)]) -> Node {
    names.iter().fold(to, |node, (there, here)| match from.get(there) {
        Some(value) => node.attr(here, value),
        None => node,
    })
}

/// Someone could not decrypt a message of ours: the ids, the device asking, and which attempt this is.
#[derive(Debug, PartialEq)]
pub struct RetryAsked {
    pub ids: Vec<String>,
    pub device: Jid,
    pub chat: Jid,
    pub attempt: u32,
}

/// None when it is no such receipt, makes no sense, or was asked too often. When the receipt has a `<keys>` child,
/// give the whole receipt to `Keys::start_session`. The attempt is only a claim, so count the resends as well.
pub fn read_retry(receipt: &Node, device: &Device) -> Option<RetryAsked> {
    let is_retry = receipt.tag == "receipt" && receipt.get("type") == Some("retry");
    let retry = receipt.child("retry").filter(|_| is_retry)?;
    let attempt = retry.get("count").map_or(Some(1), |count| count.parse().ok())?;
    let from = receipt.jid("from")?;
    let chat = person(&from);
    let (device, chat) = if !is_person(&chat) {
        (receipt.jid("participant")?, chat)
    } else if is_me(&from, device) {
        (from, person(&receipt.jid("recipient")?))
    } else if receipt.get("recipient").is_none() {
        (from, chat)
    } else {
        return None;
    };
    let listed = receipt.child("list").map(Node::children).unwrap_or_default().iter().filter_map(|item| item.get("id"));
    let ids: Vec<_> = receipt.get("id").into_iter().chain(listed).map(String::from).collect();
    (attempt < MAX_ATTEMPTS && !ids.is_empty()).then_some(RetryAsked { ids, device, chat, attempt })
}

/// The `<ack>` for a receipt, notification or call, or for a message that `read_envelope` refused.
pub fn ack(node: &Node, device: &Device) -> Node {
    let copied =
        [("id", "id"), ("from", "to"), ("participant", "participant"), ("recipient", "recipient"), ("type", "type")];
    let mut ack = copy_attrs(Node::new("ack").attr("class", &node.tag), node, &copied);
    if node.tag == "message"
        && let Some(me) = &device.me
    {
        ack = ack.attr("from", me);
    }
    let unreadable = matches!(node.tag.as_str(), "message" | "status") && read_envelope(node, device).is_err();
    if unreadable { ack.attr("error", PARSING_ERROR) } else { ack }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use libsignal_protocol::KeyPair;
    use rand::TryRngCore;
    use serde_json::Value;

    const ANN: &str = "15550002222@s.whatsapp.net";
    const ANN_LID: &str = "900000000002@lid";

    /// Baileys' results, made with its own pure functions.
    pub fn fixture(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }
    pub fn node(json: &Value) -> Node {
        let mut node = Node::new(json["tag"].as_str().unwrap());
        for (key, value) in json["attrs"].as_object().unwrap() {
            node = node.attr(key, value.as_str().unwrap());
        }
        match &json["content"] {
            Value::Array(nodes) => node.nodes(nodes.iter().map(self::node).collect::<Vec<_>>()),
            Value::String(text) => node.text(text),
            _ => node,
        }
    }
    /// The order of attributes means nothing.
    pub fn sorted(mut node: Node) -> Node {
        node.attrs.sort();
        if let Content::Nodes(nodes) = node.content {
            node.content = Content::Nodes(nodes.into_iter().map(sorted).collect());
        }
        node
    }
    fn messages() -> Value {
        fixture(include_str!("../../tests/fixtures/messages.json"))
    }
    fn hex(json: &Value) -> Vec<u8> {
        let text = json.as_str().unwrap();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn device() -> Device {
        let key = || KeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
        Device {
            registration_id: 0x0102,
            noise: key(),
            identity: key(),
            signed_prekey_id: 1,
            signed_prekey: key(),
            signed_prekey_signature: vec![0; 64],
            adv_secret: [0; 32],
            me: Some("15550001111:7@s.whatsapp.net".parse().unwrap()),
            lid: Some("900000000001:7@lid".parse().unwrap()),
            account: b"account".to_vec(),
            routing: None,
        }
    }
    fn message(attrs: &[(&str, &str)], enc: &[&str]) -> Node {
        let node = Node::new("message").attr("id", "M1").attr("t", 1_700_000_000).attr("type", "text");
        let node = attrs.iter().fold(node, |node, (key, value)| node.attr(key, value));
        if enc.is_empty() {
            return node;
        }
        node.nodes(enc.iter().map(|kind| Node::new("enc").attr("type", kind).bytes([1, 2])).collect::<Vec<_>>())
    }
    fn answer(message: &Node) -> Node {
        let device = device();
        let mut nodes = handled(message, &read_envelope(message, &device).unwrap(), &device);
        assert_eq!(nodes.len(), 1);
        nodes.remove(0)
    }
    #[track_caller]
    fn check(node: &Node, tag: &str, attrs: &[(&str, &str)]) {
        let expected = attrs.iter().fold(Node::new(tag), |node, (key, value)| node.attr(key, value));
        assert_eq!(sorted(Node { content: Content::Empty, ..node.clone() }), sorted(expected));
    }

    #[test]
    fn reads_envelopes_and_acks_like_baileys() {
        let device = device();
        for case in messages()["envelopes"].as_array().unwrap() {
            let stanza = node(&case["node"]);
            let mut expected = node(&case["ack"]);
            let Ok(got) = read_envelope(&stanza, &device) else {
                assert!(case["envelope"].is_null(), "refused {stanza:?}");
                expected = expected.attr("error", 487);
                assert_eq!(sorted(ack(&stanza, &device)), sorted(expected));
                continue;
            };
            let want = &case["envelope"];
            assert_eq!(got.id, want["id"].as_str().unwrap());
            assert_eq!(got.chat.to_string(), want["chat"].as_str().unwrap());
            assert_eq!(got.sender.to_string(), want["sender"].as_str().unwrap());
            assert_eq!(got.from_me, want["from_me"].as_bool().unwrap());
            assert_eq!(got.push_name.as_deref(), want["push_name"].as_str());
            assert_eq!(got.ts, want["ts"].as_u64().unwrap());
            if !got.from_me {
                assert_eq!(got.sender_alt.map(|jid| jid.to_string()).as_deref(), want["sender_alt"].as_str());
            }
            assert_eq!(sorted(ack(&stanza, &device)), sorted(expected));
        }
        for case in messages()["acks"].as_array().unwrap() {
            assert_eq!(sorted(ack(&node(&case["node"]), &device)), sorted(node(&case["ack"])));
        }
    }

    #[test]
    fn our_own_messages_belong_to_the_person_we_wrote_to() {
        let device = device();
        let sent = [("from", "900000000001@lid"), ("recipient", ANN_LID), ("peer_recipient_pn", ANN)];
        let got = read_envelope(&message(&sent, &["msg"]), &device).unwrap();
        assert!(got.from_me && !got.peer && !got.offline);
        assert_eq!((got.chat.to_string().as_str(), got.chat_alt), (ANN_LID, Some(ANN.parse().unwrap())));
        assert_eq!(got.sender_alt.unwrap().to_string(), "15550001111@s.whatsapp.net");
        assert_eq!(got.payloads, [Payload { kind: Some(Kind::Message), ciphertext: vec![1, 2] }]);

        let peer = [("from", "15550001111@s.whatsapp.net"), ("category", "peer"), ("offline", "0")];
        let got = read_envelope(&message(&peer, &["pkmsg"]), &device).unwrap();
        assert!(got.peer && got.from_me && got.offline);
        assert_eq!(got.payloads[0].kind, Some(Kind::PreKey));
    }

    #[test]
    fn never_mixes_up_people() {
        let device = device();
        // Someone else's LID with the digits of our phone number, and the other way round.
        for from in ["15550001111@lid", "900000000001@s.whatsapp.net"] {
            assert!(!read_envelope(&message(&[("from", from)], &["msg"]), &device).unwrap().from_me);
        }
        // A wrong or useless second address is ignored.
        for pair in [("sender_pn", "15550001111@s.whatsapp.net"), ("sender_pn", "5@lid"), ("sender_lid", ANN_LID)] {
            assert_eq!(read_envelope(&message(&[("from", ANN_LID), pair], &["msg"]), &device).unwrap().chat_alt, None);
        }
        // A device hosted by Meta is still the same person.
        let hosted = message(&[("from", "15550002222:99@hosted"), ("sender_lid", ANN_LID)], &["msg"]);
        let got = read_envelope(&hosted, &device).unwrap();
        assert_eq!((got.chat.to_string().as_str(), got.sender.server.as_str()), (ANN, "hosted"));
        assert_eq!(got.chat_alt.unwrap().to_string(), ANN_LID);

        let me = "15550001111@s.whatsapp.net";
        for nonsense in [
            vec![("from", ANN), ("recipient", "15550003333@s.whatsapp.net")],
            vec![("from", ANN), ("category", "peer")],
            vec![("from", me), ("recipient", "")],
            vec![("from", me), ("recipient", "1-2@g.us")],
            vec![("from", "1-2@g.us"), ("participant", "x")],
            vec![("from", "1-2@g.us"), ("participant", "1-2@g.us")],
            vec![("from", "s.whatsapp.net")],
        ] {
            assert!(read_envelope(&message(&nonsense, &["msg"]), &device).is_err(), "{nonsense:?}");
        }
        let untimed = Node::new("message").attr("id", "M").attr("from", ANN);
        assert!(read_envelope(&untimed, &device).is_err());
        assert!(read_envelope(&untimed.attr("t", "soon"), &device).is_err());
    }

    #[test]
    fn unpads_like_baileys() {
        for case in messages()["unpad"].as_array().unwrap() {
            let got = unpad(&hex(&case["padded"])).ok().map(|message| message.encode_to_vec());
            assert_eq!(got, case["message"].as_str().map(|_| hex(&case["message"])), "{case}");
        }
        for seed in 0..2000u32 {
            let bytes: Vec<u8> = (0..seed % 64).map(|_| rand::random()).collect();
            let _ = unpad(&bytes);
        }
    }

    #[test]
    fn pads_and_wraps_like_baileys() {
        for case in messages()["deviceSent"].as_array().unwrap() {
            let message = proto::Message::decode(&*hex(&case["message"])).unwrap();
            let strip = |padded: Vec<u8>| {
                let padding = *padded.last().unwrap();
                let end = padded.len() - usize::from(padding);
                assert!((1..=16).contains(&padding) && padded[end..].iter().all(|byte| *byte == padding));
                padded[..end].to_vec()
            };
            for _ in 0..50 {
                let (theirs, ours) = plaintexts(&ANN.parse().unwrap(), &message);
                assert_eq!((unpad(&theirs).unwrap(), unpad(&ours).unwrap()), (message.clone(), message.clone()));
                assert_eq!((strip(theirs), strip(ours)), (hex(&case["message"]), hex(&case["ours"])));
            }
        }
    }

    #[test]
    fn makes_ids_like_whatsapp_web() {
        let id = new_id();
        assert_eq!((id.len(), &id[..4]), (22, "3EB0"));
        assert!(id.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F')));
        assert_ne!(id, new_id());
    }

    #[test]
    fn answers_handled_messages_with_one_receipt() {
        let me = "15550001111:2@s.whatsapp.net";
        let other = "15550002222:3@s.whatsapp.net";
        let id = ("id", "M1");

        let got = answer(&message(&[("from", other)], &["msg"]));
        check(&got, "receipt", &[id, ("to", other), ("type", "inactive")]);

        let got = answer(&message(&[("from", me), ("recipient", ANN)], &["msg"]));
        check(&got, "receipt", &[id, ("to", me), ("type", "sender"), ("recipient", ANN)]);

        let peer = message(&[("from", me), ("category", "peer")], &["msg"]);
        check(&answer(&peer), "receipt", &[id, ("to", me), ("type", "peer_msg")]);
        let got = history_received(&read_envelope(&peer, &device()).unwrap());
        check(&got, "receipt", &[id, ("to", "15550001111@s.whatsapp.net"), ("type", "hist_sync")]);

        let got = answer(&message(&[("from", "1-2@g.us"), ("participant", other)], &["skmsg"]));
        check(&got, "receipt", &[id, ("to", "1-2@g.us"), ("participant", other), ("type", "inactive")]);

        let status = message(&[("from", "status@broadcast"), ("participant", other)], &["skmsg"]);
        let expected =
            [id, ("to", "status@broadcast"), ("participant", other), ("type", "inactive"), ("class", "status")];
        check(&answer(&status), "receipt", &expected);
        check(&answer(&Node { tag: "status".into(), ..status }), "receipt", &expected);
    }

    #[test]
    fn acks_what_came_without_content() {
        let from_us = ("from", "15550001111:7@s.whatsapp.net");
        let common = [("id", "M1"), ("class", "message"), ("type", "text"), from_us];
        let withheld = message(&[("from", ANN)], &[]).nodes([Node::new("unavailable").attr("type", "view_once")]);
        check(&answer(&withheld), "ack", &[&common[..], &[("to", ANN)]].concat());
        let channel = message(&[("from", "1@newsletter")], &[]).nodes([Node::new("plaintext").bytes([1])]);
        check(&answer(&channel), "ack", &[&common[..], &[("to", "1@newsletter")]].concat());
    }

    #[test]
    fn asks_again_with_keys_and_then_gives_up() {
        let device = device();
        let from = "15550001111:2@s.whatsapp.net";
        let stanza = message(&[("from", from), ("recipient", ANN)], &["msg"]);
        let first = retry_request(&stanza, 1, &device, None);
        assert_eq!(first.len(), 1);
        check(&first[0], "receipt", &[("id", "M1"), ("type", "retry"), ("to", from), ("recipient", ANN)]);
        let retry = [("count", "1"), ("id", "M1"), ("t", "1700000000"), ("v", "1")];
        check(first[0].child("retry").unwrap(), "retry", &retry);
        assert_eq!(first[0].child("registration").unwrap().data(), [0, 0, 1, 2]);
        assert!(first[0].child("keys").is_none());

        let keys = Node::new("keys").nodes([Node::new("type").bytes([5])]);
        let second = retry_request(&stanza, KEYS_FROM_ATTEMPT, &device, Some(keys)).remove(0);
        assert_eq!(second.child("retry").unwrap().get("count"), Some("2"));
        assert_eq!(second.child("keys").unwrap().children()[1].data(), b"account");
        let again = retry_request(&stanza, 3, &device, second.child("keys").cloned()).remove(0);
        assert_eq!(again.child("keys").unwrap().all("device-identity").count(), 1);

        let group = message(&[("from", "1-2@g.us"), ("participant", ANN)], &["msg"]);
        check(
            &retry_request(&group, 1, &device, None)[0],
            "receipt",
            &[("id", "M1"), ("type", "retry"), ("to", "1-2@g.us"), ("participant", ANN)],
        );
        assert_eq!(retry_request(&stanza, MAX_ATTEMPTS, &device, None)[0].tag, "receipt");
        assert_eq!(retry_request(&stanza, MAX_ATTEMPTS + 1, &device, None), [ack(&stanza, &device)]);
    }

    #[test]
    fn reads_requests_to_send_again() {
        let device = device();
        let receipt = |attrs: &[(&str, &str)], count: &str| {
            let node = Node::new("receipt").attr("id", "M1").attr("type", "retry");
            let node = attrs.iter().fold(node, |node, (key, value)| node.attr(key, value));
            node.nodes([Node::new("retry").attr("id", "M1").attr("count", count)])
        };
        let other = "15550002222:3@s.whatsapp.net";
        let mut asked = RetryAsked {
            ids: vec!["M1".into()],
            device: other.parse().unwrap(),
            chat: ANN.parse().unwrap(),
            attempt: 1,
        };
        assert_eq!(read_retry(&receipt(&[("from", other)], "1"), &device).unwrap(), asked);
        let mine = "15550001111:2@s.whatsapp.net";
        asked.device = mine.parse().unwrap();
        asked.attempt = 4;
        assert_eq!(read_retry(&receipt(&[("from", mine), ("recipient", ANN)], "4"), &device).unwrap(), asked);

        let list = Node::new("list").nodes([Node::new("item").attr("id", "M2"), Node::new("item")]);
        let two = receipt(&[("from", other)], "1").nodes([Node::new("retry"), list]);
        assert_eq!(read_retry(&two, &device).unwrap().ids, ["M1", "M2"]);

        for (attrs, count) in [
            (vec![("from", other)], "5"),
            (vec![("from", other)], "99999999999999"),
            (vec![("from", other)], "x"),
            (vec![("from", other), ("recipient", ANN)], "1"),
            (vec![("from", mine)], "1"),
            (vec![("from", "1-2@g.us")], "1"),
            (vec![], "1"),
        ] {
            assert_eq!(read_retry(&receipt(&attrs, count), &device), None, "{attrs:?} {count}");
        }
        let delivery = Node::new("receipt").attr("id", "M1").attr("from", other);
        assert_eq!(read_retry(&delivery, &device), None);
    }

    #[test]
    fn builds_messages_for_every_device() {
        let device = device();
        let copy = |to: &str, kind| Copy { to: to.parse().unwrap(), kind, ciphertext: vec![7] };
        let copies = [copy(ANN, Kind::Message), copy("15550001111:2@s.whatsapp.net", Kind::Message)];
        let to: Jid = "15550002222:3@s.whatsapp.net".parse().unwrap();
        let node = outgoing("M1", &to, &copies, &device);
        check(&node, "message", &[("id", "M1"), ("to", ANN), ("type", "text")]);
        assert_eq!(node.children().len(), 1);
        let participants = node.child("participants").unwrap().children();
        check(&participants[1], "to", &[("jid", "15550001111:2@s.whatsapp.net")]);
        check(&participants[1].children()[0], "enc", &[("v", "2"), ("type", "msg")]);
        assert_eq!(participants[1].children()[0].data(), [7]);
        let node = outgoing("M1", &to, &[copy(ANN, Kind::PreKey)], &device);
        assert_eq!(node.child("device-identity").unwrap().data(), b"account");

        let fields = [("id", "M1"), ("type", "text"), ("device_fanout", "false")];
        let again = resend("M1", &to, &copy(ANN, Kind::PreKey), 2, &device);
        check(&again, "message", &[&fields[..], &[("to", ANN)]].concat());
        check(again.child("enc").unwrap(), "enc", &[("v", "2"), ("type", "pkmsg"), ("count", "2")]);
        assert!(again.child("device-identity").is_some());
        let mine = "900000000001:2@lid";
        let again = resend("M1", &to, &copy(mine, Kind::Message), 1, &device);
        check(&again, "message", &[&fields[..], &[("to", mine), ("recipient", ANN)]].concat());
        assert!(again.child("device-identity").is_none());
    }
}
