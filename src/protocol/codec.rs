//! WhatsApp's binary format for `Node`.
use super::node::{Content, Node};
use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::Deserialize;
use std::{collections::HashMap, io::Read, sync::LazyLock};

/// The version of the token dictionary, sent in the connection header.
pub const DICTIONARY: u8 = 3;

const LIST_EMPTY: u8 = 0;
/// The first of four bytes that each select a second dictionary.
const DOUBLE: u8 = 236;
const INTEROP_JID: u8 = 245;
const FB_JID: u8 = 246;
const AD_JID: u8 = 247;
const LIST_8: u8 = 248;
const LIST_16: u8 = 249;
const JID_PAIR: u8 = 250;
const HEX_8: u8 = 251;
const BINARY_8: u8 = 252;
const BINARY_20: u8 = 253;
const BINARY_32: u8 = 254;
const NIBBLE_8: u8 = 255;

const COMPRESSED: u8 = 2;
/// Limits on what we accept from the network. Real frames stay far below both.
const MAX_INFLATED: u64 = 16 << 20;
const MAX_DEPTH: u8 = 64;

/// WhatsApp Web's dictionary: frequent strings that are sent as one or two bytes.
#[derive(Default, Deserialize)]
struct Tokens<'a> {
    #[serde(borrow)]
    single: Vec<&'a str>,
    #[serde(borrow)]
    double: Vec<Vec<&'a str>>,
}

// The file is part of the program, and a test checks that it loads.
static TOKENS: LazyLock<Tokens<'static>> =
    LazyLock::new(|| serde_json::from_str(include_str!("tokens.json")).unwrap_or_default());

/// The bytes that stand for each token. Single tokens start at 1, since 0 is the empty list.
static CODES: LazyLock<HashMap<&str, Vec<u8>>> = LazyLock::new(|| {
    let single = (1..).zip(&TOKENS.single).map(|(code, token)| (*token, vec![code]));
    let double = (DOUBLE..).zip(&TOKENS.double).flat_map(|(dictionary, tokens)| {
        (0..=u8::MAX).zip(tokens).map(move |(code, token)| (*token, vec![dictionary, code]))
    });
    single.chain(double).collect()
});

/// The plain bytes of a node, starting with the 0 byte that means "not compressed".
pub fn encode(node: &Node) -> Vec<u8> {
    let mut out = vec![0];
    write_node(&mut out, node);
    out
}

fn write_node(out: &mut Vec<u8>, node: &Node) {
    let has_content = node.content != Content::Empty;
    write_list(out, 1 + 2 * node.attrs.len() + usize::from(has_content));
    write_string(out, &node.tag);
    for (key, value) in &node.attrs {
        write_string(out, key);
        write_string(out, value);
    }
    match &node.content {
        Content::Empty => {}
        Content::Text(text) => write_string(out, text),
        Content::Bytes(bytes) => write_bytes(out, bytes),
        Content::Nodes(nodes) => {
            write_list(out, nodes.len());
            nodes.iter().for_each(|child| write_node(out, child));
        }
    }
}

// shortcut: a list holds at most 65,535 items, split a request before it gets that long.
fn write_list(out: &mut Vec<u8>, length: usize) {
    match length {
        0 => out.push(LIST_EMPTY),
        1..=0xFF => out.extend([LIST_8, length as u8]),
        _ => {
            out.push(LIST_16);
            out.extend((length as u16).to_be_bytes());
        }
    }
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = (bytes.len() as u32).to_be_bytes();
    match bytes.len() {
        0..=0xFF => out.extend([BINARY_8, length[3]]),
        0x100..=0xF_FFFF => out.extend([BINARY_20, length[1], length[2], length[3]]),
        _ => {
            out.push(BINARY_32);
            out.extend(length);
        }
    }
    out.extend(bytes);
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    if let Some(code) = CODES.get(text) {
        out.extend(code);
    } else if !write_packed(out, text) && !write_jid(out, text) {
        write_bytes(out, text.as_bytes());
    }
}

/// Two characters per byte, for numbers and upper-case hex.
fn write_packed(out: &mut Vec<u8>, text: &str) -> bool {
    let nibble = |c| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'-' => Some(10),
        b'.' => Some(11),
        _ => None,
    };
    let hex = |c| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    if text.is_empty() || text.len() > 127 {
        return false;
    }
    let (tag, digits) = if let Some(digits) = text.bytes().map(nibble).collect::<Option<Vec<_>>>() {
        (NIBBLE_8, digits)
    } else if let Some(digits) = text.bytes().map(hex).collect::<Option<Vec<_>>>() {
        (HEX_8, digits)
    } else {
        return false;
    };
    let odd = (digits.len() % 2) as u8;
    out.extend([tag, digits.len().div_ceil(2) as u8 | odd << 7]);
    out.extend(digits.chunks(2).map(|pair| pair[0] << 4 | pair.get(1).unwrap_or(&15)));
    true
}

/// Writes an address in its short form, but only when reading that back gives exactly the same text.
fn write_jid(out: &mut Vec<u8>, text: &str) -> bool {
    let Some((left, server)) = text.split_once('@') else { return false };
    if server.is_empty() || server.contains('@') || left.contains('_') {
        return false;
    }
    let Some((user, device)) = left.split_once(':') else {
        out.push(JID_PAIR);
        match left {
            "" => out.push(LIST_EMPTY),
            user => write_string(out, user),
        }
        write_string(out, server);
        return true;
    };
    let domain = match server {
        "s.whatsapp.net" => 0,
        "lid" => 1,
        "hosted" => 128,
        "hosted.lid" => 129,
        _ => return false,
    };
    let Some(number) = device.parse::<u8>().ok().filter(|number| number.to_string() == device) else { return false };
    out.extend([AD_JID, domain, number]);
    write_string(out, user);
    true
}

/// Reads a decrypted frame, which may be compressed.
pub fn decode(frame: &[u8]) -> Result<Node> {
    let (flags, body) = frame.split_first().context("empty frame")?;
    if flags & COMPRESSED == 0 {
        return Reader { left: body }.node(0);
    }
    let mut inflated = Vec::new();
    ZlibDecoder::new(body).take(MAX_INFLATED + 1).read_to_end(&mut inflated).context("bad compressed frame")?;
    ensure!(inflated.len() as u64 <= MAX_INFLATED, "compressed frame is too large");
    Reader { left: &inflated }.node(0)
}

struct Reader<'a> {
    left: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (taken, left) = self.left.split_at_checked(count).context("frame ends too early")?;
        self.left = left;
        Ok(taken)
    }

    fn number(&mut self, bytes: usize) -> Result<usize> {
        Ok(self.take(bytes)?.iter().fold(0, |number, byte| number << 8 | usize::from(*byte)))
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn node(&mut self, depth: u8) -> Result<Node> {
        ensure!(depth < MAX_DEPTH, "nodes are nested too deeply");
        let first = self.byte()?;
        let size = self.list(first)?.filter(|size| *size > 0).context("not a node")?;
        let mut node = Node { tag: self.string()?, ..Node::default() };
        ensure!(!node.tag.is_empty(), "node without a tag");
        for _ in 0..(size - 1) / 2 {
            node.attrs.push((self.string()?, self.string()?));
        }
        if size % 2 == 0 {
            node.content = self.content(depth)?;
        }
        Ok(node)
    }

    fn content(&mut self, depth: u8) -> Result<Content> {
        let first = self.byte()?;
        if let Some(count) = self.list(first)? {
            // Collecting a `Result` reserves nothing up front, so a false count costs no memory.
            return Ok(Content::Nodes((0..count).map(|_| self.node(depth + 1)).collect::<Result<_>>()?));
        }
        Ok(match self.binary(first)? {
            Some(bytes) => Content::Bytes(bytes.into()),
            None => Content::Text(self.string_from(first)?),
        })
    }

    /// The number of items, if this byte starts a list.
    fn list(&mut self, first: u8) -> Result<Option<usize>> {
        Ok(match first {
            LIST_EMPTY => Some(0),
            LIST_8 => Some(self.number(1)?),
            LIST_16 => Some(self.number(2)?),
            _ => None,
        })
    }

    fn binary(&mut self, first: u8) -> Result<Option<&'a [u8]>> {
        let length = match first {
            BINARY_8 => self.number(1)?,
            BINARY_20 => self.number(3)? & 0xF_FFFF,
            BINARY_32 => self.number(4)?,
            _ => return Ok(None),
        };
        self.take(length).map(Some)
    }

    fn string(&mut self) -> Result<String> {
        let first = self.byte()?;
        self.string_from(first)
    }

    fn string_from(&mut self, first: u8) -> Result<String> {
        match first {
            JID_PAIR => {
                let (user, server) = (self.plain()?, self.plain()?);
                ensure!(!server.is_empty(), "address without a server");
                Ok(format!("{user}@{server}"))
            }
            AD_JID => self.device_jid(),
            FB_JID => Ok(format!("{}:{}@{}", self.plain()?, self.number(2)?, self.plain()?)),
            INTEROP_JID => {
                let (user, device, network) = (self.plain()?, self.number(2)?, self.number(2)?);
                let after = self.left;
                // The server part may be missing.
                let server = self.plain().unwrap_or_else(|_| {
                    self.left = after;
                    "interop".into()
                });
                Ok(format!("{network}-{user}:{device}@{server}"))
            }
            _ => self.plain_from(first),
        }
    }

    fn device_jid(&mut self) -> Result<String> {
        let server = match self.byte()? {
            0 => "s.whatsapp.net",
            1 => "lid",
            129 => "hosted.lid",
            other if other & 0x81 == 0x80 => "hosted",
            other => bail!("unknown kind of address: {other}"),
        };
        let device = self.byte()?;
        let user = self.plain()?;
        Ok(if device == 0 { format!("{user}@{server}") } else { format!("{user}:{device}@{server}") })
    }

    /// A string that is not an address. The parts of an address are read with this, so that they cannot nest.
    fn plain(&mut self) -> Result<String> {
        let first = self.byte()?;
        self.plain_from(first)
    }

    fn plain_from(&mut self, first: u8) -> Result<String> {
        if let Some(bytes) = self.binary(first)? {
            return Ok(String::from_utf8_lossy(bytes).into_owned());
        }
        let token = match first {
            LIST_EMPTY => return Ok(String::new()),
            NIBBLE_8 | HEX_8 => return self.packed(first),
            DOUBLE..=239 => {
                let index = self.number(1)?;
                TOKENS.double.get(usize::from(first - DOUBLE)).and_then(|tokens| tokens.get(index))
            }
            _ => TOKENS.single.get(usize::from(first) - 1),
        };
        Ok(token.with_context(|| format!("unknown token {first}"))?.to_string())
    }

    fn packed(&mut self, tag: u8) -> Result<String> {
        let alphabet: &[u8] = if tag == HEX_8 { b"0123456789ABCDEF" } else { b"0123456789-." };
        let length = self.number(1)?;
        let bytes = self.take(length & 127)?;
        let mut digits: Vec<u8> = bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]).collect();
        // The top bit says that the last half byte is filler.
        if length > 127 {
            digits.pop();
        }
        let read = |digit: u8| alphabet.get(usize::from(digit)).map(|c| char::from(*c));
        digits.into_iter().map(read).collect::<Option<_>>().context("bad packed string")
    }
}

/// `tests/fixtures/codec.json` was made with Baileys.
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    static FIXTURE: LazyLock<Value> =
        LazyLock::new(|| serde_json::from_str(include_str!("../../tests/fixtures/codec.json")).unwrap());

    pub fn unhex(hex: &Value) -> Vec<u8> {
        let digits = hex.as_str().unwrap().as_bytes().chunks(2);
        digits.map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    pub fn node(json: &Value) -> Node {
        let mut node = Node::new(json["tag"].as_str().unwrap());
        for (key, value) in json["attrs"].as_object().into_iter().flatten() {
            node = node.attr(key, value.as_str().unwrap());
        }
        match &json["content"] {
            Value::Null => node,
            Value::String(text) => node.text(text),
            Value::Array(children) => node.nodes(children.iter().map(self::node).collect::<Vec<_>>()),
            content if content["bytes"].is_string() => node.bytes(unhex(&content["bytes"])),
            content if content["repeat"].is_array() => {
                let part = |index| content["repeat"][index].as_u64().unwrap();
                node.bytes(vec![part(0) as u8; part(1) as usize])
            }
            content => {
                let count = content["times"][0].as_u64().unwrap() as usize;
                node.nodes(vec![self::node(&content["times"][1]); count])
            }
        }
    }

    #[test]
    fn writes_and_reads_the_same_bytes_as_baileys() {
        for case in FIXTURE["cases"].as_array().unwrap() {
            let original = node(&case["node"]);
            let bytes = encode(&original);
            if case["hex"].is_string() {
                assert_eq!(bytes, unhex(&case["hex"]), "{}", case["node"]);
            } else {
                assert_eq!(case["length"], bytes.len(), "{}", case["node"]);
                assert_eq!(case["sha256"], sha256(&bytes), "{}", case["node"]);
            }
            let expected = if case["decoded"].is_null() { original } else { node(&case["decoded"]) };
            assert_eq!(decode(&bytes).unwrap(), expected);
        }
    }

    #[test]
    fn reads_what_only_the_server_sends() {
        for case in FIXTURE["reads"].as_array().unwrap() {
            assert_eq!(decode(&unhex(&case["hex"])).unwrap(), node(&case["decoded"]), "{}", case["name"]);
        }
    }

    #[test]
    fn every_token() {
        let all = || TOKENS.single.iter().chain(TOKENS.double.iter().flatten());
        assert_eq!((TOKENS.single.len(), all().count(), CODES.len()), (235, 235 + 4 * 256, 235 + 4 * 256));
        let node = Node::new("x").nodes(all().map(|token| Node::new(token)).collect::<Vec<_>>());
        assert_eq!(FIXTURE["every_token"], sha256(&encode(&node)));
        assert_eq!(decode(&encode(&node)).unwrap(), node);
    }

    #[test]
    fn refuses_garbage() {
        let bomb = {
            let mut zip =
                flate2::read::ZlibEncoder::new(std::io::repeat(0).take(2 * MAX_INFLATED), flate2::Compression::fast());
            let mut out = vec![COMPRESSED];
            zip.read_to_end(&mut out).unwrap();
            out
        };
        let deep_lists = [vec![0], [LIST_8, 2, 5, LIST_8, 1].repeat(1 << 20)].concat();
        let deep_jids = [vec![0, LIST_8, 1], vec![JID_PAIR; 1 << 20]].concat();
        let empty_tag = vec![0, LIST_8, 1, LIST_EMPTY];
        for bad in [vec![], vec![0], vec![0, 0], vec![0, 5], vec![2, 1, 2], empty_tag, deep_lists, deep_jids] {
            assert!(decode(&bad).is_err());
        }
        assert_eq!(decode(&bomb).unwrap_err().to_string(), "compressed frame is too large");
        let nest = |levels| (1..levels).fold(Node::new("a"), |inner, _| Node::new("a").nodes([inner]));
        assert!(decode(&encode(&nest(MAX_DEPTH))).is_ok());
        assert!(decode(&encode(&nest(MAX_DEPTH + 1))).is_err());
    }

    #[test]
    fn damaged_frames_never_panic() {
        let mut random = StdRng::seed_from_u64(7);
        let small = |list: &str| -> Vec<Vec<u8>> {
            let cases = FIXTURE[list].as_array().unwrap().iter();
            cases.filter(|case| case["hex"].is_string()).map(|case| unhex(&case["hex"])).collect()
        };
        for frame in small("cases") {
            for end in 0..frame.len() {
                assert!(decode(&frame[..end]).is_err(), "{end} of {frame:?}");
            }
        }
        for frame in [small("cases"), small("reads")].concat() {
            for _ in 0..1000 {
                let mut damaged = frame.clone();
                for _ in 0..random.random_range(1..4) {
                    let position = random.random_range(0..damaged.len());
                    damaged[position] = random.random();
                }
                let _ = decode(&damaged);
            }
        }
    }
}
