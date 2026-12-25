//! The Noise XX handshake and the encryption of everything after it.
use super::{
    codec,
    proto::{
        CertChain, HandshakeMessage,
        cert_chain::{NoiseCertificate, noise_certificate::Details},
        handshake_message::{ClientFinish, ClientHello},
    },
};
use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, anyhow, ensure};
use hkdf::Hkdf;
use libsignal_protocol::{KeyPair, PublicKey};
use prost::Message;
use rand::{TryRngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

/// WhatsApp's own certificate key, which vouches for all its servers.
pub const ROOT: [u8; 32] = [
    0x14, 0x23, 0x75, 0x57, 0x4d, 0x0a, 0x58, 0x71, 0x66, 0xaa, 0xe7, 0x1e, 0xbe, 0x51, 0x64, 0x37, 0xc4, 0xa2, 0x8b,
    0x73, 0xe3, 0x69, 0x5c, 0x6c, 0xe1, 0xf7, 0xf9, 0x54, 0x5d, 0xa8, 0xee, 0x6b,
];
const ROOT_SERIAL: u32 = 0;
const PATTERN: &[u8; 32] = b"Noise_XX_25519_AESGCM_SHA256\0\0\0\0";
const HEADER: [u8; 4] = [b'W', b'A', 6, codec::DICTIONARY];

/// The bytes of a public key as WhatsApp sends them, without libsignal's type byte.
pub fn raw(key: &PublicKey) -> &[u8] {
    key.public_key_bytes()
}

/// Checks a signature by a 32-byte public key.
pub fn signed_by(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    key.len() == 32
        && PublicKey::from_djb_public_key_bytes(key).is_ok_and(|key| key.verify_signature(message, signature))
}

/// AES-256-GCM with a counter in place of random nonces.
pub struct Cipher {
    aes: Aes256Gcm,
    counter: u32,
}

impl Cipher {
    fn new(key: &[u8]) -> Self {
        Self { aes: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)), counter: 0 }
    }

    fn nonce(&mut self) -> Result<[u8; 12]> {
        let mut nonce = [0; 12];
        nonce[8..].copy_from_slice(&self.counter.to_be_bytes());
        // Using a nonce twice would break the encryption.
        self.counter = self.counter.checked_add(1).context("this connection has been used up")?;
        Ok(nonce)
    }

    fn seal_with(&mut self, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        // Checked before the nonce is used up, so that the connection survives.
        ensure!(msg.len() + 16 < 1 << 24, "too large to send");
        let nonce = self.nonce()?;
        self.aes.encrypt(Nonce::from_slice(&nonce), Payload { msg, aad }).map_err(|_| anyhow!("could not encrypt"))
    }

    fn open_with(&mut self, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce()?;
        let opened = self.aes.decrypt(Nonce::from_slice(&nonce), Payload { msg, aad });
        opened.map_err(|_| anyhow!("WhatsApp's data was damaged on the way"))
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal_with(plaintext, &[])
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open_with(ciphertext, &[])
    }
}

/// What both sides of a handshake keep up to date: keys, and a hash of everything said so far.
struct Transcript {
    hash: [u8; 32],
    salt: [u8; 32],
    cipher: Cipher,
}

impl Transcript {
    fn new() -> Self {
        let mut new = Self { hash: *PATTERN, salt: *PATTERN, cipher: Cipher::new(PATTERN) };
        new.add(&HEADER);
        new
    }

    fn add(&mut self, data: &[u8]) {
        self.hash = Sha256::new().chain_update(self.hash).chain_update(data).finalize().into();
    }

    fn derive(&self, secret: &[u8]) -> Result<([u8; 32], [u8; 32])> {
        let (mut first, mut second) = ([0; 32], [0; 32]);
        let mut both = [0; 64];
        let keys = Hkdf::<Sha256>::new(Some(&self.salt), secret);
        keys.expand(&[], &mut both).map_err(|_| anyhow!("could not derive keys"))?;
        first.copy_from_slice(&both[..32]);
        second.copy_from_slice(&both[32..]);
        Ok((first, second))
    }

    /// Mixes the secret that `ours` and `theirs` share into the keys.
    fn agree(&mut self, ours: &KeyPair, theirs: &[u8]) -> Result<()> {
        ensure!(theirs.len() == 32, "handshake with a malformed key");
        let secret = ours.calculate_agreement(&PublicKey::from_djb_public_key_bytes(theirs)?)?;
        let (salt, key) = self.derive(&secret)?;
        (self.salt, self.cipher) = (salt, Cipher::new(&key));
        Ok(())
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let sealed = self.cipher.seal_with(plaintext, &self.hash)?;
        self.add(&sealed);
        Ok(sealed)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let opened = self.cipher.open_with(ciphertext, &self.hash)?;
        self.add(ciphertext);
        Ok(opened)
    }
}

/// Our side of the handshake, waiting for the server's answer.
pub struct Handshake {
    transcript: Transcript,
    ephemeral: KeyPair,
}

impl Handshake {
    /// Also returns the first bytes to send. `routing` is `edge_routing` data from an earlier connection.
    pub fn start(routing: Option<&[u8]>) -> Result<(Self, Vec<u8>)> {
        let ephemeral = KeyPair::generate(&mut OsRng.unwrap_err());
        let mut transcript = Transcript::new();
        transcript.add(raw(&ephemeral.public_key));

        let client_hello = Some(ClientHello { ephemeral: Some(raw(&ephemeral.public_key).into()) });
        let hello = HandshakeMessage { client_hello, ..Default::default() };
        let mut out = Vec::new();
        if let Some(routing) = routing.filter(|routing| !routing.is_empty()) {
            out.extend(b"ED\0\x01");
            out.extend(frame(routing)?);
        }
        out.extend(HEADER);
        out.extend(frame(&hello.encode_to_vec())?);
        Ok((Self { transcript, ephemeral }, out))
    }

    /// Checks that the answer comes from WhatsApp. Returns the frame to send, and the ciphers for sending and receiving.
    /// `root` is always `ROOT`, except in tests.
    pub fn finish(
        self,
        answer: &[u8],
        root: &[u8; 32],
        noise: &KeyPair,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Cipher, Cipher)> {
        let Self { mut transcript, ephemeral } = self;
        let hello = HandshakeMessage::decode(answer).context("bad handshake answer")?.server_hello;
        let hello = hello.context("handshake answer without a server hello")?;
        let their_ephemeral = hello.ephemeral();
        transcript.add(their_ephemeral);
        transcript.agree(&ephemeral, their_ephemeral)?;
        let their_static = transcript.open(hello.r#static())?;
        transcript.agree(&ephemeral, &their_static)?;
        let certificates = transcript.open(hello.payload())?;
        verify(&certificates, &their_static, root)?;

        let sealed_static = transcript.seal(raw(&noise.public_key))?;
        transcript.agree(noise, their_ephemeral)?;
        let sealed_payload = transcript.seal(payload)?;
        let client_finish = Some(ClientFinish { r#static: Some(sealed_static), payload: Some(sealed_payload) });
        let finish = HandshakeMessage { client_finish, ..Default::default() };
        let (send, receive) = transcript.derive(&[])?;
        Ok((frame(&finish.encode_to_vec())?, Cipher::new(&send), Cipher::new(&receive)))
    }
}

/// The root key must have signed the intermediate certificate, that one the leaf, and the leaf must name the key this
/// server used in the handshake.
fn verify(chain: &[u8], server_key: &[u8], root: &[u8; 32]) -> Result<()> {
    let chain = CertChain::decode(chain).context("bad server certificate")?;
    let (_, intermediate) = check(chain.intermediate, root, ROOT_SERIAL).context("bad intermediate certificate")?;
    let serial = intermediate.serial.context("intermediate certificate without a serial")?;
    let (leaf_key, _) = check(chain.leaf, &key_of(&intermediate)?, serial).context("bad leaf certificate")?;
    ensure!(leaf_key == server_key, "the server's certificate belongs to a different key");
    Ok(())
}

fn key_of(certificate: &Details) -> Result<[u8; 32]> {
    certificate.key().try_into().context("certificate with a malformed key")
}

/// One certificate that must be signed by `issuer`. Returns the key it vouches for, and its details.
fn check(certificate: Option<NoiseCertificate>, issuer: &[u8; 32], serial: u32) -> Result<([u8; 32], Details)> {
    let certificate = certificate.context("missing")?;
    ensure!(signed_by(issuer, certificate.details(), certificate.signature()), "wrong signature");
    let details = Details::decode(certificate.details())?;
    ensure!(details.issuer_serial == Some(serial), "wrong issuer");
    Ok((key_of(&details)?, details))
}

/// Puts the length in front, in 3 bytes.
pub fn frame(payload: &[u8]) -> Result<Vec<u8>> {
    let length = (payload.len() as u64).to_be_bytes();
    ensure!(payload.len() < 1 << 24, "too large to send");
    Ok([&length[5..], payload].concat())
}

/// Cuts the incoming bytes into frames, however they were split up on the way.
/// The 3-byte length limits an unfinished frame to 16 MiB.
#[derive(Default)]
pub struct Frames {
    bytes: Vec<u8>,
    used: usize,
}

impl Frames {
    pub fn feed(&mut self, data: &[u8]) {
        self.bytes.drain(..self.used);
        self.used = 0;
        self.bytes.extend(data);
    }

    /// The next complete frame.
    pub fn next(&mut self) -> Option<Vec<u8>> {
        let (length, rest) = self.bytes[self.used..].split_first_chunk::<3>()?;
        let length = length.iter().fold(0, |length, byte| length << 8 | usize::from(*byte));
        let frame = rest.get(..length)?.to_vec();
        self.used += 3 + length;
        Some(frame)
    }
}

/// A server with its own root key.
#[cfg(test)]
pub(super) mod fake {
    use super::*;
    use crate::protocol::proto::handshake_message::ServerHello;

    pub struct Server {
        pub root: KeyPair,
        pub intermediate: KeyPair,
        pub key: KeyPair,
        pub chain: CertChain,
    }

    pub fn pair() -> KeyPair {
        KeyPair::generate(&mut OsRng.unwrap_err())
    }

    pub fn certificate(key: &KeyPair, serial: u32, issuer: &KeyPair, issuer_serial: u32) -> Option<NoiseCertificate> {
        let details = Details {
            serial: Some(serial),
            issuer_serial: Some(issuer_serial),
            key: Some(raw(&key.public_key).into()),
            ..Default::default()
        }
        .encode_to_vec();
        let signature = issuer.calculate_signature(&details, &mut OsRng.unwrap_err()).unwrap().into();
        Some(NoiseCertificate { details: Some(details), signature: Some(signature) })
    }

    impl Server {
        pub fn new() -> Self {
            let (root, intermediate, key) = (pair(), pair(), pair());
            let chain = CertChain {
                intermediate: certificate(&intermediate, 5, &root, ROOT_SERIAL),
                leaf: certificate(&key, 6, &intermediate, 5),
            };
            Self { root, intermediate, key, chain }
        }

        pub fn root(&self) -> [u8; 32] {
            raw(&self.root.public_key).try_into().unwrap()
        }

        /// The answer to a `ClientHello`, and what is needed to read the reply to it.
        pub fn answer(&self, hello: &[u8]) -> (Vec<u8>, Waiting) {
            let hello = HandshakeMessage::decode(hello).unwrap().client_hello.unwrap();
            let (theirs, ephemeral, mut transcript) = (hello.ephemeral().to_vec(), pair(), Transcript::new());
            transcript.add(&theirs);
            transcript.add(raw(&ephemeral.public_key));
            transcript.agree(&ephemeral, &theirs).unwrap();
            let key = transcript.seal(raw(&self.key.public_key)).unwrap();
            transcript.agree(&self.key, &theirs).unwrap();
            let payload = transcript.seal(&self.chain.encode_to_vec()).unwrap();
            let server_hello = Some(ServerHello {
                ephemeral: Some(raw(&ephemeral.public_key).into()),
                r#static: Some(key),
                payload: Some(payload),
            });
            let answer = HandshakeMessage { server_hello, ..Default::default() };
            (answer.encode_to_vec(), Waiting { transcript, ephemeral })
        }
    }

    pub struct Waiting {
        transcript: Transcript,
        ephemeral: KeyPair,
    }

    impl Waiting {
        /// The client's key and payload, and the ciphers for sending and receiving.
        pub fn finish(mut self, finish: &[u8]) -> (Vec<u8>, Vec<u8>, Cipher, Cipher) {
            let finish = HandshakeMessage::decode(finish).unwrap().client_finish.unwrap();
            let key = self.transcript.open(finish.r#static()).unwrap();
            self.transcript.agree(&self.ephemeral, &key).unwrap();
            let payload = self.transcript.open(finish.payload()).unwrap();
            let (receive, send) = self.transcript.derive(&[]).unwrap();
            (key, payload, Cipher::new(&send), Cipher::new(&receive))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        fake::{Server, certificate, pair},
        *,
    };

    /// The server's answer to a new handshake, and the result of handling it.
    fn attempt(server: &Server, damage: impl Fn(&mut Vec<u8>)) -> Result<()> {
        let (client, first) = Handshake::start(None).unwrap();
        let (mut answer, _) = server.answer(&first[7..]);
        damage(&mut answer);
        client.finish(&answer, &server.root(), &pair(), b"payload").map(|_| ())
    }

    fn error(server: &Server) -> String {
        format!("{:#}", attempt(server, |_| ()).unwrap_err())
    }

    #[test]
    fn talks_to_a_server_with_a_valid_certificate() {
        let (server, noise) = (Server::new(), pair());
        let (client, first) = Handshake::start(None).unwrap();
        assert_eq!(first[..7], [b'W', b'A', 6, 3, 0, 0, 36]);
        let (answer, waiting) = server.answer(&first[7..]);
        let (finish, mut send, mut receive) = client.finish(&answer, &server.root(), &noise, b"payload").unwrap();
        let (key, payload, mut server_send, mut server_receive) = waiting.finish(&finish[3..]);
        assert_eq!((key.as_slice(), payload.as_slice()), (raw(&noise.public_key), b"payload".as_slice()));

        // Each direction counts for itself.
        for text in [b"one".as_slice(), b"", b"three"] {
            assert_eq!(server_receive.open(&send.seal(text).unwrap()).unwrap(), text);
        }
        assert_eq!(receive.open(&server_send.seal(b"back").unwrap()).unwrap(), b"back");

        let sealed = send.seal(b"secret").unwrap();
        assert!(server_receive.open(&[&sealed[..3], &[sealed[3] ^ 1], &sealed[4..]].concat()).is_err());
    }

    #[test]
    fn frames_cannot_be_repeated_or_left_out() {
        let ciphers = || (Cipher::new(&[1; 32]), Cipher::new(&[1; 32]));
        let (mut send, mut receive) = ciphers();
        let first = send.seal(b"first").unwrap();
        receive.open(&first).unwrap();
        assert!(receive.open(&first).is_err());
        let (mut send, mut receive) = ciphers();
        send.seal(b"first").unwrap();
        assert!(receive.open(&send.seal(b"second").unwrap()).is_err());
        let mut receive = ciphers().1;
        receive.counter = 2;
        assert!(send.seal(&vec![0; 1 << 24]).is_err());
        receive.open(&send.seal(b"third").unwrap()).unwrap();
        send.counter = u32::MAX;
        assert!(send.seal(b"").is_err());
    }

    #[test]
    fn routing_goes_in_front_of_the_header() {
        let (_, plain) = Handshake::start(Some(&[])).unwrap();
        assert!(plain.starts_with(&HEADER));
        let (_, routed) = Handshake::start(Some(&[7, 8])).unwrap();
        assert!(routed.starts_with(&[&b"ED\0\x01\0\0\x02\x07\x08"[..], &HEADER].concat()));
        assert_eq!(routed.len(), plain.len() + 9);
    }

    #[test]
    fn refuses_a_server_that_is_not_whatsapp() {
        let good = Server::new();
        let (client, first) = Handshake::start(None).unwrap();
        let (answer, _) = good.answer(&first[7..]);
        let refused = client.finish(&answer, &ROOT, &pair(), b"").map(|_| ()).unwrap_err();
        assert_eq!(format!("{refused:#}"), "bad intermediate certificate: wrong signature");

        let with = |change: &dyn Fn(&mut Server)| {
            let mut server = Server::new();
            change(&mut server);
            error(&server)
        };
        let another = "the server's certificate belongs to a different key";
        assert_eq!(with(&|s| s.key = pair()), another);
        assert_eq!(with(&|s| s.chain.leaf = certificate(&pair(), 6, &s.intermediate, 5)), another);
        let leaf = "bad leaf certificate: ";
        assert_eq!(with(&|s| s.chain.leaf = certificate(&s.key, 6, &s.key, 5)), format!("{leaf}wrong signature"));
        assert_eq!(with(&|s| s.chain.leaf = certificate(&s.key, 6, &s.root, 5)), format!("{leaf}wrong signature"));
        assert_eq!(with(&|s| s.chain.leaf = certificate(&s.key, 6, &s.intermediate, 4)), format!("{leaf}wrong issuer"));
        assert_eq!(with(&|s| s.chain.leaf = None), format!("{leaf}missing"));
        let middle = "bad intermediate certificate: ";
        let issuer = |s: &mut Server| s.chain.intermediate = certificate(&s.intermediate, 5, &s.root, 1);
        assert_eq!(with(&issuer), format!("{middle}wrong issuer"));
        assert_eq!(with(&|s| s.chain.intermediate = None), format!("{middle}missing"));
        assert_eq!(
            with(&|s| s.chain.intermediate.as_mut().unwrap().signature = None),
            format!("{middle}wrong signature")
        );
    }

    #[test]
    fn refuses_a_damaged_answer() {
        let server = Server::new();
        assert!(attempt(&server, |_| ()).is_ok());
        assert!(attempt(&server, Vec::clear).is_err());
        let length = server.answer(&Handshake::start(None).unwrap().1[7..]).0.len();
        for position in 0..length {
            assert!(attempt(&server, |answer| answer[position] ^= 1).is_err(), "byte {position}");
            assert!(attempt(&server, |answer| answer.truncate(position)).is_err(), "cut at {position}");
        }
    }

    #[test]
    fn finds_frames_however_they_arrive() {
        let payloads = [vec![1; 5], vec![], vec![2; 300], vec![3]];
        let stream = payloads.iter().map(|payload| frame(payload).unwrap()).collect::<Vec<_>>().concat();
        for step in 1..=stream.len() {
            let (mut frames, mut found) = (Frames::default(), vec![]);
            for part in stream.chunks(step) {
                frames.feed(part);
                found.extend(std::iter::from_fn(|| frames.next()));
            }
            assert_eq!(found, payloads, "in steps of {step}");
        }
        assert!(frame(&vec![0; 1 << 24]).is_err());
    }
}
