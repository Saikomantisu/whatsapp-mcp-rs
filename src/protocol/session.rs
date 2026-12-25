//! End-to-end encryption with one other device, using libsignal.
use super::{
    jid::Jid,
    keys::{Device, Keys, rng},
    node::Node,
};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use futures_util::FutureExt;
use libsignal_protocol::{
    CiphertextMessage, DeviceId, Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyId,
    PreKeyRecord, PreKeySignalMessage, PreKeyStore, ProtocolAddress, PublicKey, SessionRecord, SessionStore,
    SignalMessage, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
    message_decrypt, message_encrypt, process_prekey_bundle,
};
use rusqlite::{OptionalExtension, params};
use std::{fmt, time::SystemTime};

type Signal<T> = Result<T, SignalProtocolError>;

/// The `<type>` of a key bundle: Curve25519 keys.
const KEY_TYPE: [u8; 1] = [5];

/// The `type` of an `<enc>` element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `pkmsg`: starts a session.
    PreKey,
    /// `msg`: continues one.
    Message,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreKey => "pkmsg",
            Self::Message => "msg",
        }
    }
}

/// Why `decrypt` failed: `error.downcast_ref::<Undecryptable>()`. Any other error is a problem with our own file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecryptable {
    /// This message was decrypted before: acknowledge and ignore it.
    Duplicate,
    /// The keys do not fit or the message is damaged: ask the sender for a retry.
    Retry,
}

impl fmt::Display for Undecryptable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Duplicate => "message was already decrypted",
            Self::Retry => "message cannot be decrypted",
        })
    }
}

/// Everything below is synchronous: libsignal's futures never wait, since the store is local.
impl Keys {
    /// Fails with `Undecryptable` when the message, not our file, is the problem.
    pub fn decrypt(&self, from: &Jid, kind: Kind, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let from = self.address(from)?;
        let result = self.tx(|| {
            let message = match kind {
                Kind::PreKey => CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(ciphertext)?),
                Kind::Message => CiphertextMessage::SignalMessage(SignalMessage::try_from(ciphertext)?),
            };
            let (mut sessions, mut identities, mut prekeys, mut kyber) = (self, self, self, self);
            now(message_decrypt(
                &message,
                &from,
                &mut sessions,
                &mut identities,
                &mut prekeys,
                &self,
                &mut kyber,
                &mut rng(),
            ))
        });
        result.map_err(|error| match error.downcast_ref() {
            Some(SignalProtocolError::DuplicatedMessage(..)) => error.context(Undecryptable::Duplicate),
            None | Some(SignalProtocolError::FfiBindingError(_)) => error, // see `failed`
            Some(_) => error.context(Undecryptable::Retry),
        })
    }

    /// Needs a session: see `has_session` and `start_session`.
    pub fn encrypt(&self, to: &Jid, plaintext: &[u8]) -> Result<(Kind, Vec<u8>)> {
        let (mut sessions, mut identities) = (self, self);
        let to = self.address(to)?;
        let message =
            self.tx(|| now(message_encrypt(plaintext, &to, &mut sessions, &mut identities, SystemTime::now())))?;
        let kind = match message {
            CiphertextMessage::PreKeySignalMessage(_) => Kind::PreKey,
            CiphertextMessage::SignalMessage(_) => Kind::Message,
            _ => bail!("libsignal made an unexpected kind of message"),
        };
        Ok((kind, message.serialize().to_vec()))
    }

    /// Whether `encrypt` can be used. A session the other side never answered expires after 30 days.
    pub fn has_session(&self, with: &Jid) -> Result<bool> {
        let session = now(self.load_session(&self.address(with)?))?;
        Ok(session.map(|session| session.has_usable_sender_chain(SystemTime::now())).transpose()?.unwrap_or(false))
    }

    pub fn delete_session(&self, with: &Jid) -> Result<()> {
        let with = self.address(with)?;
        let (name, device) = row(&with);
        self.db.execute("DELETE FROM session WHERE name = ? AND device = ?", params![name, device])?;
        Ok(())
    }

    /// Starts a session from a key bundle: a `<user>` element of a key response, or a retry `<receipt>`, which has
    /// `<registration>` beside `<keys>`. An earlier session is kept for messages still under way.
    pub fn start_session(&self, with: &Jid, bundle: &Node) -> Result<()> {
        let with = self.address(with)?;
        let bundle = read_bundle(with.device_id(), bundle)?;
        let (mut sessions, mut identities) = (self, self);
        self.tx(|| {
            now(process_prekey_bundle(&with, &mut sessions, &mut identities, &bundle, SystemTime::now(), &mut rng()))
        })
    }

    /// When a person's sessions were made under their phone number and their LID becomes known, the sessions move over.
    /// Covers all their devices. Where `to` already has a session, that one is used from then on.
    pub fn move_sessions(&self, from: &Jid, to: &Jid) -> Result<()> {
        let (from, to) = (from.bare().to_string(), to.bare().to_string());
        self.tx(|| {
            self.db.execute(
                "UPDATE OR REPLACE identity SET name = ?2 WHERE name = ?1
                 AND device NOT IN (SELECT device FROM session WHERE name = ?2)",
                [&from, &to],
            )?;
            self.db.execute("UPDATE OR IGNORE session SET name = ?2 WHERE name = ?1", [&from, &to])?;
            self.db.execute("INSERT OR REPLACE INTO person VALUES (?1, ?2)", [&from, &to])?;
            Ok(())
        })
    }

    /// The LID of a phone-number address, once `move_sessions` was told. Without device part.
    pub fn lid(&self, phone: &Jid) -> Result<Option<Jid>> {
        let mut query = self.db.prepare_cached("SELECT lid FROM person WHERE phone = ?")?;
        let lid = query.query_row([phone.bare().to_string()], |row| row.get::<_, String>(0)).optional()?;
        lid.map(|lid| lid.parse()).transpose()
    }

    /// The only place that decides which session belongs to an address: the one of the LID if we know it, because the
    /// other side has one session per device, whichever address the server names. The server is part of the name,
    /// because a phone number and a LID can have the same digits.
    fn address(&self, jid: &Jid) -> Result<ProtocolAddress> {
        let name = self.lid(jid)?.unwrap_or_else(|| jid.bare()).to_string();
        Ok(ProtocolAddress::new(name, DeviceId::from(u32::from(jid.device))))
    }

    /// The body of the request that gives the server `count` one-time keys: registration, type, identity, list, skey.
    /// Keys that were generated but never confirmed are offered again.
    pub fn prekey_upload(&self, count: u32) -> Result<Vec<Node>> {
        self.tx(|| {
            self.db.execute("UPDATE prekey SET state = 0 WHERE state = 1", [])?;
            let ready: u32 = self.db.query_row("SELECT count(*) FROM prekey WHERE state = 0", [], |row| row.get(0))?;
            for _ in ready..count {
                self.new_prekey(0)?;
            }
            self.db.execute(
                "UPDATE prekey SET state = 1 WHERE id IN (SELECT id FROM prekey WHERE state = 0 ORDER BY id LIMIT ?)",
                [count],
            )?;
            let mut offered = self.db.prepare("SELECT record FROM prekey WHERE state = 1 ORDER BY id")?;
            let list = offered.query_and_then([], |row| -> Result<Node> {
                let key = PreKeyRecord::deserialize(&row.get::<_, Vec<u8>>(0)?)?;
                Ok(key_node("key", key.id()?.into(), &key.public_key()?, None))
            })?;
            let device = self.device()?;
            Ok(vec![
                Node::new("registration").bytes(device.registration_id.to_be_bytes()),
                Node::new("type").bytes(KEY_TYPE),
                Node::new("identity").bytes(device.identity.public_key.public_key_bytes()),
                Node::new("list").nodes(list.collect::<Result<Vec<_>>>()?),
                signed_key_node(&device),
            ])
        })
    }

    /// The server confirmed the last upload.
    pub fn prekeys_uploaded(&self) -> Result<()> {
        self.db.execute("UPDATE prekey SET state = 2 WHERE state = 1", [])?;
        Ok(())
    }

    /// The `<keys>` element of a retry receipt we send: one fresh one-time key and our identity.
    pub fn retry_keys(&self) -> Result<Node> {
        let device = self.device()?;
        // Given to one sender only, so it counts as published and the server never gets it.
        let (id, key) = self.new_prekey(2)?;
        Ok(Node::new("keys").nodes([
            Node::new("type").bytes(KEY_TYPE),
            Node::new("identity").bytes(device.identity.public_key.public_key_bytes()),
            key_node("key", id, &key.public_key, None),
            signed_key_node(&device),
            Node::new("device-identity").bytes(device.account),
        ]))
    }

    fn new_prekey(&self, state: u8) -> Result<(u32, KeyPair)> {
        self.tx(|| {
            // Ids are 24 bits and never 0: after 0xffffff comes 1.
            let next = "UPDATE device SET last_prekey = last_prekey % 0xffffff + 1 RETURNING last_prekey";
            let id: u32 = self.db.prepare_cached(next)?.query_row([], |row| row.get(0))?;
            let key = KeyPair::generate(&mut rng());
            let record = PreKeyRecord::new(id.into(), &key).serialize()?;
            self.db
                .prepare_cached("INSERT OR REPLACE INTO prekey (id, record, state) VALUES (?, ?, ?)")?
                .execute(params![id, record, state])?;
            Ok((id, key))
        })
    }
}

/// `name` and `device` as stored.
fn row(address: &ProtocolAddress) -> (&str, u32) {
    (address.name(), address.device_id().into())
}

fn now<T>(work: impl Future<Output = Signal<T>>) -> Result<T> {
    Ok(work.now_or_never().context("libsignal waited for something")??)
}

fn key_node(tag: &str, id: u32, key: &PublicKey, signature: Option<&[u8]>) -> Node {
    let mut parts = vec![
        Node::new("id").bytes(&id.to_be_bytes()[1..]), // 3 bytes
        Node::new("value").bytes(key.public_key_bytes()),
    ];
    parts.extend(signature.map(|signature| Node::new("signature").bytes(signature)));
    Node::new(tag).nodes(parts)
}

fn signed_key_node(device: &Device) -> Node {
    let signature = Some(device.signed_prekey_signature.as_slice());
    key_node("skey", device.signed_prekey_id, &device.signed_prekey.public_key, signature)
}

/// A bundle never has a post-quantum key: WhatsApp uses plain X3DH. libsignal checks the signature later.
fn read_bundle(device: DeviceId, node: &Node) -> Result<PreKeyBundle> {
    let number = |node: &Node, tag, length| -> Result<u32> {
        let node = node.need_child(tag)?;
        ensure!(node.data().len() == length, "<{tag}> should have {length} bytes, not {}", node.data().len());
        Ok(node.number())
    };
    let public = |node: &Node, tag| -> Result<PublicKey> {
        PublicKey::from_djb_public_key_bytes(node.need_child(tag)?.data()).with_context(|| format!("bad <{tag}>"))
    };
    let keys = node.child("keys").unwrap_or(node);
    ensure!(keys.child("type").is_none_or(|kind| kind.data() == KEY_TYPE), "the keys are of an unknown type");
    let signed = keys.need_child("skey")?;
    let one_time = keys
        .child("key")
        .map(|key| -> Result<_> { Ok((PreKeyId::from(number(key, "id", 3)?), public(key, "value")?)) });
    Ok(PreKeyBundle::new(
        number(node, "registration", 4)?,
        device,
        one_time.transpose()?,
        number(signed, "id", 3)?.into(),
        public(signed, "value")?,
        signed.need_child("signature")?.data().to_vec(),
        public(keys, "identity")?.into(),
    )?)
}

/// Marks an error as coming from our file. libsignal never makes this variant itself, so `decrypt` can tell.
fn failed(error: impl fmt::Display) -> SignalProtocolError {
    SignalProtocolError::FfiBindingError(error.to_string())
}

/// For store methods that libsignal never calls here.
fn unused<T>() -> Signal<T> {
    Err(SignalProtocolError::InvalidArgument("not used with WhatsApp".into()))
}

// On `&Keys` and not `Keys`, because libsignal wants several exclusive stores at once and ours are one file.
#[async_trait(?Send)]
impl SessionStore for &Keys {
    async fn load_session(&self, address: &ProtocolAddress) -> Signal<Option<SessionRecord>> {
        let (name, device) = row(address);
        let sql = "SELECT record FROM session WHERE name = ? AND device = ?";
        let record = self.db.query_row(sql, params![name, device], |row| row.get::<_, Vec<u8>>(0));
        record.optional().map_err(failed)?.map(|record| SessionRecord::deserialize(&record)).transpose()
    }
    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Signal<()> {
        let (name, device) = row(address);
        let sql = "INSERT OR REPLACE INTO session (name, device, record) VALUES (?, ?, ?)";
        self.db.execute(sql, params![name, device, record.serialize()?]).map_err(failed)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for &Keys {
    async fn get_identity_key_pair(&self) -> Signal<IdentityKeyPair> {
        let KeyPair { public_key, private_key } = self.device().map_err(failed)?.identity;
        Ok(IdentityKeyPair::new(public_key.into(), private_key))
    }
    async fn get_local_registration_id(&self) -> Signal<u32> {
        Ok(self.device().map_err(failed)?.registration_id)
    }
    async fn save_identity(&mut self, address: &ProtocolAddress, key: &IdentityKey) -> Signal<IdentityChange> {
        let known = self.get_identity(address).await?;
        if known.as_ref() != Some(key) {
            let (name, device) = row(address);
            let sql = "INSERT OR REPLACE INTO identity (name, device, key) VALUES (?, ?, ?)";
            self.db.execute(sql, params![name, device, key.serialize()]).map_err(failed)?;
        }
        Ok(IdentityChange::from_changed(known.is_some_and(|known| known != *key)))
    }
    // shortcut: a changed identity key (reinstall or new phone) is accepted silently, like the first one.
    // Upgrade when the app can tell the user "the security code changed".
    async fn is_trusted_identity(&self, _: &ProtocolAddress, _: &IdentityKey, _: Direction) -> Signal<bool> {
        Ok(true)
    }
    async fn get_identity(&self, address: &ProtocolAddress) -> Signal<Option<IdentityKey>> {
        let (name, device) = row(address);
        let sql = "SELECT key FROM identity WHERE name = ? AND device = ?";
        let key = self.db.query_row(sql, params![name, device], |row| row.get::<_, Vec<u8>>(0));
        key.optional().map_err(failed)?.map(|key| IdentityKey::decode(&key)).transpose()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for &Keys {
    async fn get_pre_key(&self, id: PreKeyId) -> Signal<PreKeyRecord> {
        let sql = "SELECT record FROM prekey WHERE id = ?";
        let record = self.db.query_row(sql, [u32::from(id)], |row| row.get::<_, Vec<u8>>(0));
        PreKeyRecord::deserialize(&record.optional().map_err(failed)?.ok_or(SignalProtocolError::InvalidPreKeyId)?)
    }
    async fn save_pre_key(&mut self, _: PreKeyId, _: &PreKeyRecord) -> Signal<()> {
        unused()
    }
    async fn remove_pre_key(&mut self, id: PreKeyId) -> Signal<()> {
        self.db.execute("DELETE FROM prekey WHERE id = ?", [u32::from(id)]).map_err(failed)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for &Keys {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Signal<SignedPreKeyRecord> {
        let device = self.device().map_err(failed)?;
        if u32::from(id) != device.signed_prekey_id {
            return Err(SignalProtocolError::InvalidSignedPreKeyId);
        }
        let created = Timestamp::from_epoch_millis(0); // not recorded, and only used for rotation
        Ok(SignedPreKeyRecord::new(id, created, &device.signed_prekey, &device.signed_prekey_signature))
    }
    async fn save_signed_pre_key(&mut self, _: SignedPreKeyId, _: &SignedPreKeyRecord) -> Signal<()> {
        unused()
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for &Keys {
    async fn get_kyber_pre_key(&self, _: KyberPreKeyId) -> Signal<KyberPreKeyRecord> {
        Err(SignalProtocolError::InvalidKyberPreKeyId) // we never hand one out
    }
    async fn save_kyber_pre_key(&mut self, _: KyberPreKeyId, _: &KyberPreKeyRecord) -> Signal<()> {
        unused()
    }
    async fn mark_kyber_pre_key_used(&mut self, _: KyberPreKeyId) -> Signal<()> {
        unused()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, prelude::BASE64_STANDARD};
    use libsignal_protocol::PrivateKey;
    use serde_json::{Value, json};
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    };
    use tempfile::TempDir;

    type Sealed = (Kind, Vec<u8>);

    fn open(folder: &TempDir) -> Keys {
        Keys::open(&folder.path().join("keys.db")).unwrap()
    }
    fn jid(text: &str) -> Jid {
        text.parse().unwrap()
    }
    /// What the server answers when someone asks for our keys.
    fn user_node(keys: &Keys) -> Node {
        let mut parts = keys.prekey_upload(1).unwrap();
        keys.prekeys_uploaded().unwrap();
        let one_time = parts.remove(3).children()[0].clone();
        parts.push(one_time);
        Node::new("user").nodes(parts)
    }
    /// The bundle without `tag`, and with `new` in its place if given.
    fn change(bundle: &Node, tag: &str, new: Option<Node>) -> Node {
        let kept = bundle.children().iter().filter(|part| part.tag != tag).cloned();
        Node::new(&bundle.tag).nodes(kept.chain(new).collect::<Vec<_>>())
    }
    fn why(result: Result<Vec<u8>>) -> Option<Undecryptable> {
        result.unwrap_err().downcast_ref().copied()
    }
    fn number(keys: &Keys, sql: &str) -> u32 {
        keys.db.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    /// Two people. `alice` can write to `bob`, who has not received anything yet.
    struct Pair {
        folders: [TempDir; 2],
        alice: Keys,
        bob: Keys,
        to_alice: Jid,
        to_bob: Jid,
    }
    fn pair() -> Pair {
        let folders = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (alice, bob) = (open(&folders[0]), open(&folders[1]));
        let (to_alice, to_bob) = (jid("111:3@lid"), jid("222@s.whatsapp.net"));
        assert!(!alice.has_session(&to_bob).unwrap());
        assert!(alice.encrypt(&to_bob, b"too early").is_err());
        alice.start_session(&to_bob, &user_node(&bob)).unwrap();
        assert!(alice.has_session(&to_bob).unwrap());
        Pair { folders, alice, bob, to_alice, to_bob }
    }
    impl Pair {
        fn alice_says(&self, text: &str) -> Sealed {
            self.alice.encrypt(&self.to_bob, text.as_bytes()).unwrap()
        }
        fn bob_says(&self, text: &str) -> Sealed {
            self.bob.encrypt(&self.to_alice, text.as_bytes()).unwrap()
        }
        fn at_bob(&self, (kind, bytes): &Sealed) -> Result<Vec<u8>> {
            self.bob.decrypt(&self.to_alice, *kind, bytes)
        }
        fn at_alice(&self, (kind, bytes): &Sealed) -> Result<Vec<u8>> {
            self.alice.decrypt(&self.to_bob, *kind, bytes)
        }
        /// One message each way, after which both sides send `msg`.
        fn greet(&self) {
            assert_eq!(self.at_bob(&self.alice_says("hi")).unwrap(), b"hi");
            assert_eq!(self.at_alice(&self.bob_says("hello")).unwrap(), b"hello");
        }
    }

    #[test]
    fn reads_messages_late_and_only_once() {
        let p = pair();
        let first: Vec<_> = (0..4).map(|n| p.alice_says(&format!("first {n}"))).collect();
        assert!(first.iter().all(|(kind, _)| *kind == Kind::PreKey));
        for n in [2, 0, 3] {
            assert_eq!(p.at_bob(&first[n]).unwrap(), format!("first {n}").into_bytes());
        }
        assert_eq!(why(p.at_bob(&first[0])), Some(Undecryptable::Duplicate));

        let reply = p.bob_says("reply");
        assert_eq!(reply.0, Kind::Message);
        assert_eq!(p.at_alice(&reply).unwrap(), b"reply");
        assert_eq!(why(p.at_alice(&reply)), Some(Undecryptable::Duplicate));
        let next = p.alice_says("next");
        assert_eq!(next.0, Kind::Message);
        assert_eq!(p.at_bob(&next).unwrap(), b"next");
        assert_eq!(p.at_bob(&first[1]).unwrap(), b"first 1", "late, from before the reply");
    }

    #[test]
    fn a_damaged_message_does_no_harm() {
        let p = pair();
        let first = p.alice_says("one");
        let damaged = |(kind, bytes): &Sealed, at: usize| {
            let mut bytes = bytes.clone();
            bytes[at] ^= 1;
            (*kind, bytes)
        };
        let check = |message: &Sealed, text: &[u8]| {
            for at in 0..message.1.len() {
                p.bob
                    .tx(|| -> Result<()> {
                        match p.at_bob(&damaged(message, at)) {
                            // Half of the version byte and the sender's registration id are not covered in a `pkmsg`.
                            Ok(read) => assert_eq!((message.0, read.as_slice()), (Kind::PreKey, text), "byte {at}"),
                            error => assert_eq!(why(error), Some(Undecryptable::Retry), "byte {at}"),
                        }
                        bail!("undo")
                    })
                    .unwrap_err();
            }
            for end in [0, 1, 20, message.1.len() - 1] {
                let cut = (message.0, message.1[..end].to_vec());
                assert_eq!(why(p.at_bob(&cut)), Some(Undecryptable::Retry), "cut at {end}");
            }
            assert_eq!(p.at_bob(message).unwrap(), text);
        };
        check(&first, b"one");
        p.at_alice(&p.bob_says("reply")).unwrap();
        check(&p.alice_says("two"), b"two");
        assert_eq!(
            why(p.bob.decrypt(&jid("999@lid"), Kind::Message, &p.alice_says("x").1)),
            Some(Undecryptable::Retry)
        );
    }

    #[test]
    fn a_problem_with_our_own_file_is_not_blamed_on_the_message() {
        let p = pair();
        let message = p.alice_says("one");
        p.bob.db.execute_batch("DROP TABLE identity").unwrap();
        assert_eq!(why(p.at_bob(&message)), None);
    }

    #[test]
    fn sessions_survive_a_restart() {
        let mut p = pair();
        p.greet();
        for round in 0..3 {
            (p.alice, p.bob) = (open(&p.folders[0]), open(&p.folders[1]));
            assert_eq!(p.at_bob(&p.alice_says(&format!("a{round}"))).unwrap(), format!("a{round}").into_bytes());
            assert_eq!(p.at_alice(&p.bob_says(&format!("b{round}"))).unwrap(), format!("b{round}").into_bytes());
        }
    }

    #[test]
    fn a_message_whose_handling_failed_can_be_decrypted_again() {
        let p = pair();
        let fails = |message: &Sealed| {
            let result = p.bob.tx(|| -> Result<()> {
                p.at_bob(message)?;
                bail!("could not save it")
            });
            assert_eq!(result.unwrap_err().to_string(), "could not save it");
        };
        let first = p.alice_says("one");
        fails(&first);
        assert_eq!(number(&p.bob, "SELECT count(*) FROM prekey"), 1, "the one-time key is still there");
        assert_eq!(p.at_bob(&first).unwrap(), b"one");
        p.at_alice(&p.bob_says("reply")).unwrap();
        let second = p.alice_says("two");
        fails(&second);
        assert_eq!(p.at_bob(&second).unwrap(), b"two");
    }

    #[test]
    fn a_one_time_key_is_used_once() {
        let p = pair();
        let bundle = user_node(&p.bob);
        assert_eq!(number(&p.bob, "SELECT count(*) FROM prekey"), 2);
        p.at_bob(&p.alice_says("uses the first")).unwrap();
        assert_eq!(number(&p.bob, "SELECT id FROM prekey"), 2);

        let folders = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (carol, dave) = (open(&folders[0]), open(&folders[1]));
        for keys in [&carol, &dave] {
            keys.start_session(&p.to_bob, &bundle).unwrap();
        }
        let (kind, bytes) = carol.encrypt(&p.to_bob, b"carol").unwrap();
        assert_eq!(p.bob.decrypt(&jid("333@lid"), kind, &bytes).unwrap(), b"carol");
        assert_eq!(
            p.bob.decrypt(&jid("333@lid"), kind, &bytes).unwrap_err().downcast_ref(),
            Some(&Undecryptable::Duplicate)
        );
        let (kind, bytes) = dave.encrypt(&p.to_bob, b"dave").unwrap();
        assert_eq!(why(p.bob.decrypt(&jid("444@lid"), kind, &bytes)), Some(Undecryptable::Retry));

        // The server runs out of one-time keys when we are away for long.
        dave.start_session(&p.to_bob, &change(&bundle, "key", None)).unwrap();
        let (kind, bytes) = dave.encrypt(&p.to_bob, b"dave").unwrap();
        assert_eq!(p.bob.decrypt(&jid("444@lid"), kind, &bytes).unwrap(), b"dave");
    }

    #[test]
    fn refuses_bad_bundles() {
        let p = pair();
        let good = user_node(&p.bob);
        let other = user_node(&p.alice);
        let new = |tag: &str, bytes: &[u8]| Some(Node::new(tag).bytes(bytes));
        let short = Node::new("key").nodes([Node::new("id").bytes([0, 0, 1]), Node::new("value").bytes([9; 31])]);
        let to = jid("555@lid");
        for (what, bad) in [
            ("no registration", change(&good, "registration", None)),
            ("short registration", change(&good, "registration", new("registration", &[1]))),
            ("unknown type", change(&good, "type", new("type", &[6]))),
            ("no identity", change(&good, "identity", None)),
            ("33-byte identity", change(&good, "identity", new("identity", &[5; 33]))),
            ("someone else's identity", change(&good, "identity", other.child("identity").cloned())),
            ("no signed key", change(&good, "skey", None)),
            ("someone else's signed key", change(&good, "skey", other.child("skey").cloned())),
            ("short one-time key", change(&good, "key", Some(short))),
            ("an error", Node::new("user").nodes([Node::new("error").attr("code", 404)])),
        ] {
            assert!(p.alice.start_session(&to, &bad).is_err(), "{what}");
            assert!(!p.alice.has_session(&to).unwrap(), "{what}");
        }
        p.alice.start_session(&to, &good).unwrap();
        p.alice.delete_session(&to).unwrap();
        assert!(!p.alice.has_session(&to).unwrap());
        assert!(p.alice.has_session(&p.to_bob).unwrap());
    }

    #[test]
    fn offers_unconfirmed_keys_again() {
        let folder = tempfile::tempdir().unwrap();
        let keys = open(&folder);
        let ids = |count| -> Vec<u32> {
            let parts = keys.prekey_upload(count).unwrap();
            assert_eq!(
                parts.iter().map(|part| part.tag.as_str()).collect::<Vec<_>>(),
                ["registration", "type", "identity", "list", "skey"]
            );
            parts[3].children().iter().map(|key| key.child("id").unwrap().number()).collect()
        };
        let first = keys.prekey_upload(2).unwrap();
        assert_eq!(first, keys.prekey_upload(2).unwrap(), "the same keys, not new ones with the same ids");
        assert_eq!(ids(3), [1, 2, 3]);
        assert_eq!(ids(2), [1, 2]);
        keys.prekeys_uploaded().unwrap();
        assert_eq!(ids(2), [3, 4], "3 was not part of the confirmed upload");
        keys.prekeys_uploaded().unwrap();
        keys.prekeys_uploaded().unwrap();

        let device = keys.device().unwrap();
        keys.save_device(&device).unwrap();
        keys.db.execute("UPDATE device SET last_prekey = 0xffffff - 1", []).unwrap();
        assert_eq!(ids(3), [1, 2, 0xff_ffff], "ids start over after 24 bits");

        let lengths = |node: &Node| node.children().iter().map(|part| part.data().len()).collect::<Vec<_>>();
        assert_eq!(first[0].data(), device.registration_id.to_be_bytes());
        assert_eq!(first[1].data(), [5]);
        assert_eq!(first[2].data(), device.identity.public_key.public_key_bytes());
        assert_eq!(lengths(&first[3].children()[0]), [3, 32]);
        assert_eq!(lengths(&first[4]), [3, 32, 64]);
    }

    #[test]
    fn retry_keys_start_a_new_session() {
        let p = pair();
        p.greet();
        let mut device = p.bob.device().unwrap();
        device.account = vec![7; 100];
        p.bob.save_device(&device).unwrap();
        let keys = p.bob.retry_keys().unwrap();
        let tags = keys.children().iter().map(|part| part.tag.as_str()).collect::<Vec<_>>();
        assert_eq!(tags, ["type", "identity", "key", "skey", "device-identity"]);
        assert_eq!(keys.need_child("device-identity").unwrap().data(), [7; 100]);
        let id = keys.need_child("key").unwrap().need_child("id").unwrap().number();
        let offered = p.bob.prekey_upload(1).unwrap()[3].children()[0].need_child("id").unwrap().number();
        assert_ne!(id, offered, "the server never gets the key meant for one sender");

        let under_way = p.alice_says("sent before the retry");
        let registration = Node::new("registration").bytes(device.registration_id.to_be_bytes());
        p.alice
            .start_session(&p.to_bob, &Node::new("receipt").nodes([Node::new("retry"), registration, keys]))
            .unwrap();
        let again = p.alice_says("again");
        assert_eq!(again.0, Kind::PreKey);
        assert_eq!(p.at_bob(&again).unwrap(), b"again");
        assert_eq!(p.at_bob(&under_way).unwrap(), b"sent before the retry", "the earlier session still reads");
        p.greet();
    }

    #[test]
    fn sessions_move_to_the_lid() {
        let p = pair();
        p.greet();
        let laptop = jid("222:5@s.whatsapp.net");
        let bystander = jid("2222@s.whatsapp.net");
        for device in [&laptop, &bystander] {
            p.alice.start_session(device, &user_node(&p.bob)).unwrap();
        }
        // The same digits on the other server are another person.
        let (phone, lid) = (jid("222@s.whatsapp.net"), jid("222@lid"));
        assert!(!p.alice.has_session(&lid).unwrap());
        p.alice.move_sessions(&phone.with_device(5), &lid).unwrap();
        for device in [&phone, &laptop, &bystander, &lid, &lid.with_device(5)] {
            assert!(p.alice.has_session(device).unwrap(), "{device}");
        }
        assert_eq!(number(&p.alice, "SELECT count(*) FROM session WHERE name = '222@lid'"), 2);
        assert_eq!(number(&p.alice, "SELECT count(*) FROM identity WHERE name = '222@lid'"), 2);
        // From now on, both addresses mean the same session. That has to survive a restart.
        let mut p = p;
        p.alice = open(&p.folders[0]);
        for (to, text) in [(&lid, "by lid"), (&phone, "by number")] {
            let (kind, bytes) = p.alice.encrypt(to, text.as_bytes()).unwrap();
            assert_eq!((kind, p.at_bob(&(kind, bytes)).unwrap()), (Kind::Message, text.into()));
        }
        assert_eq!((p.alice.lid(&laptop).unwrap(), p.alice.lid(&bystander).unwrap()), (Some(lid), None));

        // Sessions under both addresses: the one of the LID stays, with its identity.
        let (phone, lid) = (jid("444@s.whatsapp.net"), jid("555@lid"));
        p.alice.start_session(&phone, &user_node(&p.alice)).unwrap();
        p.alice.start_session(&lid, &user_node(&p.bob)).unwrap();
        p.alice.move_sessions(&phone, &lid).unwrap();
        let (kind, bytes) = p.alice.encrypt(&phone, b"to bob").unwrap();
        assert_eq!(p.at_bob(&(kind, bytes)).unwrap(), b"to bob");
        let bob = p.bob.device().unwrap().identity.public_key.serialize();
        let query = "SELECT key FROM identity WHERE name = '555@lid' AND device = 0";
        assert_eq!(p.alice.db.query_row(query, [], |row| row.get::<_, Vec<u8>>(0)).unwrap(), bob.into_vec());
    }

    #[test]
    fn accepts_a_reinstalled_contact() {
        let mut p = pair();
        p.greet();
        let identity = |keys: &Keys, of: &Jid| now((&keys).get_identity(&keys.address(of).unwrap())).unwrap().unwrap();
        let before = identity(&p.bob, &p.to_alice);
        let under_way = p.alice_says("sent before the reinstall");

        p.folders[0] = tempfile::tempdir().unwrap();
        p.alice = open(&p.folders[0]);
        p.alice.start_session(&p.to_bob, &user_node(&p.bob)).unwrap();
        p.greet();
        let after = identity(&p.bob, &p.to_alice);
        assert_ne!(before, after);
        assert_eq!(*after.public_key(), p.alice.device().unwrap().identity.public_key);
        assert_eq!(p.at_bob(&under_way).unwrap(), b"sent before the reinstall");

        // The same change, found out from a new key bundle.
        p.folders[1] = tempfile::tempdir().unwrap();
        p.bob = open(&p.folders[1]);
        p.alice.start_session(&p.to_bob, &user_node(&p.bob)).unwrap();
        p.greet();
        assert_eq!(*identity(&p.alice, &p.to_bob).public_key(), p.bob.device().unwrap().identity.public_key);
    }

    /// `tests/interop/signal_peer.mjs`: the npm package `libsignal`, an implementation unrelated to ours.
    struct Peer {
        process: Child,
        input: ChildStdin,
        output: BufReader<ChildStdout>,
    }
    impl Peer {
        fn start() -> Self {
            let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/interop/signal_peer.mjs");
            std::env::var_os("LIBSIGNAL_JS")
                .expect("LIBSIGNAL_JS is the path of a node_modules folder with libsignal 7");
            let mut node = Command::new("node");
            let mut process = node.arg(script).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            let (input, output) = (process.stdin.take().unwrap(), process.stdout.take().unwrap());
            Self { process, input, output: BufReader::new(output) }
        }
        fn ask(&mut self, command: &Value) -> Value {
            writeln!(self.input, "{command}").unwrap();
            let mut line = String::new();
            self.output.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        }
        fn encrypt(&mut self, plaintext: &str) -> Sealed {
            message(&self.ask(&json!({"command": "encrypt", "plaintext": plaintext})))
        }
        /// The plaintext, or the code of the error.
        fn decrypt(&mut self, (kind, bytes): &Sealed) -> String {
            let ciphertext = BASE64_STANDARD.encode(bytes);
            let answer = self.ask(&json!({"command": "decrypt", "type": kind.as_str(), "ciphertext": ciphertext}));
            answer.get("plaintext").or(answer.get("error")).unwrap().as_str().unwrap().into()
        }
        /// Their keys as the server would send them.
        fn user_node(&mut self, one_time_id: u32) -> Node {
            let keys = self.ask(&json!({"command": "bundle", "oneTimeId": one_time_id}));
            let id = |id: u32| Node::new("id").bytes(&id.to_be_bytes()[1..]);
            let part = |tag, key| Node::new(tag).bytes(bytes(&keys[key]));
            Node::new("user").nodes([
                Node::new("registration").bytes((keys["registration"].as_u64().unwrap() as u32).to_be_bytes()),
                part("identity", "identity"),
                Node::new("skey").nodes([id(7), part("value", "signed"), part("signature", "signature")]),
                Node::new("key").nodes([id(one_time_id), part("value", "oneTime")]),
            ])
        }
        /// Lets them start a session from a bundle of ours.
        fn start_session(&mut self, registration: u32, keys: &Node) {
            let text = |node: &Node, tag| BASE64_STANDARD.encode(node.need_child(tag).unwrap().data());
            let [one_time, signed] = ["key", "skey"].map(|tag| keys.need_child(tag).unwrap());
            let answer = self.ask(&json!({
                "command": "start",
                "registration": registration,
                "identity": text(keys, "identity"),
                "signedId": signed.need_child("id").unwrap().number(),
                "signed": text(signed, "value"),
                "signature": text(signed, "signature"),
                "oneTimeId": one_time.need_child("id").unwrap().number(),
                "oneTime": text(one_time, "value"),
            }));
            assert_eq!(answer, json!({}));
        }
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            self.process.kill().ok();
            self.process.wait().ok();
        }
    }
    fn bytes(value: &Value) -> Vec<u8> {
        BASE64_STANDARD.decode(value.as_str().unwrap()).unwrap()
    }
    fn message(value: &Value) -> Sealed {
        let kind = if value["type"] == "pkmsg" { Kind::PreKey } else { Kind::Message };
        assert_eq!(value["type"], kind.as_str());
        (kind, bytes(&value["ciphertext"]))
    }

    type Late = (String, Sealed);

    /// Several turns, each with a few messages that arrive out of order and one that arrives a turn late.
    fn converse(keys: &Keys, peer: &mut Peer, them: &Jid) {
        let mut late: Option<[Late; 2]> = None;
        for turn in 0..6 {
            let theirs: Vec<_> = (0..4).map(|n| format!("theirs {turn}.{n} \u{1f44b}")).collect();
            let sent: Vec<_> = theirs.iter().map(|text| peer.encrypt(text)).collect();
            for n in [2, 0, 1] {
                assert_eq!(keys.decrypt(them, sent[n].0, &sent[n].1).unwrap(), theirs[n].as_bytes());
            }
            assert_eq!(why(keys.decrypt(them, sent[1].0, &sent[1].1)), Some(Undecryptable::Duplicate));

            let ours: Vec<_> = (0..4).map(|n| format!("ours {turn}.{n} \u{1f44b}")).collect();
            let replies: Vec<_> = ours.iter().map(|text| keys.encrypt(them, text.as_bytes()).unwrap()).collect();
            for n in [1, 2, 0] {
                assert_eq!(peer.decrypt(&replies[n]), ours[n]);
            }
            assert_eq!(peer.decrypt(&replies[2]), "DUPLICATE_MESSAGE");

            let now_late = [(theirs[3].clone(), sent[3].clone()), (ours[3].clone(), replies[3].clone())];
            if let Some([(theirs, sent), (ours, reply)]) = late.replace(now_late) {
                assert_eq!(keys.decrypt(them, sent.0, &sent.1).unwrap(), theirs.as_bytes());
                assert_eq!(peer.decrypt(&reply), ours);
            }
        }
    }

    /// The same without Node: messages recorded from it, and our session as it was stored after we answered.
    #[test]
    fn reads_recorded_messages_from_the_javascript_libsignal() {
        let recorded: Value = serde_json::from_str(include_str!("../../tests/fixtures/signal_js.json")).unwrap();
        let folder = tempfile::tempdir().unwrap();
        let keys = open(&folder);
        let pair = |name: &str| KeyPair::try_from(PrivateKey::deserialize(&bytes(&recorded[name])).unwrap()).unwrap();
        let mut device = keys.device().unwrap();
        (device.identity, device.signed_prekey) = (pair("identity"), pair("signed_prekey"));
        keys.save_device(&device).unwrap();
        let one_time = PreKeyRecord::new(1.into(), &pair("one_time_prekey")).serialize().unwrap();
        keys.db.execute("INSERT INTO prekey VALUES (1, ?, 2)", [one_time]).unwrap();

        let them = jid("777:2@lid");
        let read = |part: &str, n: usize| {
            let (kind, bytes) = message(&recorded[part][n]);
            let text = keys.decrypt(&them, kind, &bytes)?;
            assert_eq!(text, recorded[part][n]["text"].as_str().unwrap().as_bytes());
            Ok(text)
        };
        assert_eq!(recorded["opening"][0]["type"], "pkmsg");
        read("opening", 1).unwrap();
        read("opening", 0).unwrap();
        assert_eq!(why(read("opening", 1)), Some(Undecryptable::Duplicate));
        assert_eq!(why(read("following", 0)), Some(Undecryptable::Retry), "it follows an answer not given here");

        keys.db.execute("UPDATE session SET record = ?", [bytes(&recorded["session"])]).unwrap();
        assert_eq!(recorded["following"][0]["type"], "msg");
        for n in [2, 0, 1] {
            read("following", n).unwrap();
        }
        assert_eq!(why(read("following", 0)), Some(Undecryptable::Duplicate));
        assert_eq!(keys.encrypt(&them, b"answer").unwrap().0, Kind::Message);
    }

    #[test]
    #[ignore = "needs Node and LIBSIGNAL_JS"]
    fn talks_to_the_javascript_libsignal() {
        let folder = tempfile::tempdir().unwrap();
        let keys = open(&folder);
        let registration = keys.device().unwrap().registration_id;
        let them = jid("777:2@lid");

        // They write first.
        let mut peer = Peer::start();
        peer.start_session(registration, &user_node(&keys));
        let first = peer.encrypt("hello");
        assert_eq!(first.0, Kind::PreKey);
        assert_eq!(keys.decrypt(&them, first.0, &first.1).unwrap(), b"hello");
        assert_eq!(number(&keys, "SELECT count(*) FROM prekey"), 0);
        converse(&keys, &mut peer, &them);
        // They start over with the keys of a retry receipt.
        peer.start_session(registration, &keys.retry_keys().unwrap());
        assert_eq!(peer.encrypt("x").0, Kind::PreKey);
        converse(&keys, &mut peer, &them);

        // We write first, with and without a one-time key.
        for one_time in [true, false] {
            let mut peer = Peer::start();
            let mut bundle = peer.user_node(41);
            if !one_time {
                bundle = change(&bundle, "key", None);
            }
            keys.start_session(&them, &bundle).unwrap();
            let first = keys.encrypt(&them, b"hello").unwrap();
            assert_eq!(first.0, Kind::PreKey);
            assert_eq!(peer.decrypt(&first), "hello");
            assert_eq!(
                peer.ask(&json!({"command": "preKeysLeft"}))["ids"],
                if one_time { json!([]) } else { json!([41]) }
            );
            converse(&keys, &mut peer, &them);
        }
    }
}
