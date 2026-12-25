//! One protocol element: a tag with attributes and either children or bytes, much like XML.
use super::jid::Jid;
use anyhow::{Context, Result};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub content: Content,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Content {
    #[default]
    Empty,
    /// Sent as a dictionary token, packed, as an address or as plain bytes, whichever fits first.
    Text(String),
    Bytes(Vec<u8>),
    Nodes(Vec<Node>),
}

impl Node {
    pub fn new(tag: &str) -> Self {
        Self { tag: tag.into(), ..Self::default() }
    }
    pub fn attr(mut self, key: &str, value: impl ToString) -> Self {
        self.attrs.push((key.into(), value.to_string()));
        self
    }
    pub fn bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.content = Content::Bytes(bytes.into());
        self
    }
    pub fn text(mut self, text: &str) -> Self {
        self.content = Content::Text(text.into());
        self
    }
    pub fn nodes(mut self, nodes: impl Into<Vec<Node>>) -> Self {
        self.content = Content::Nodes(nodes.into());
        self
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    pub fn need(&self, key: &str) -> Result<&str> {
        self.get(key).with_context(|| format!("<{}> has no {key:?}", self.tag))
    }
    /// An attribute holding an address. A malformed one counts as absent.
    pub fn jid(&self, key: &str) -> Option<Jid> {
        self.get(key)?.parse().ok()
    }
    pub fn children(&self) -> &[Node] {
        match &self.content {
            Content::Nodes(nodes) => nodes,
            _ => &[],
        }
    }
    pub fn all<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children().iter().filter(move |n| n.tag == tag)
    }
    pub fn child(&self, tag: &str) -> Option<&Node> {
        self.children().iter().find(|n| n.tag == tag)
    }
    pub fn need_child(&self, tag: &str) -> Result<&Node> {
        self.child(tag).with_context(|| format!("<{}> has no <{tag}>", self.tag))
    }
    /// The raw content. A short value may arrive as a dictionary token, so text counts too.
    pub fn data(&self) -> &[u8] {
        match &self.content {
            Content::Bytes(bytes) => bytes,
            Content::Text(text) => text.as_bytes(),
            _ => &[],
        }
    }
    /// Content that is a big-endian number of up to 4 bytes, as used for key ids.
    pub fn number(&self) -> u32 {
        self.data().iter().take(4).fold(0, |n, byte| n << 8 | u32::from(*byte))
    }
}
