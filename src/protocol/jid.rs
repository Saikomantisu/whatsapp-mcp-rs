//! WhatsApp addresses: `user@server`, or `user:device@server` for one linked device.
use anyhow::{Error, bail};
use std::{fmt, str::FromStr};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Jid {
    pub user: String,
    pub server: String,
    /// 0 is the phone itself.
    pub device: u16,
}

impl Jid {
    pub fn new(user: &str, server: &str, device: u16) -> Self {
        Self { user: user.into(), server: server.into(), device }
    }
    /// The person or group, without the device part. `c.us` is an old spelling of `s.whatsapp.net`.
    pub fn bare(&self) -> Self {
        let server = if self.server == "c.us" { "s.whatsapp.net" } else { &self.server };
        Self::new(&self.user, server, 0)
    }
    pub fn with_device(&self, device: u16) -> Self {
        Self { device, ..self.clone() }
    }
    pub fn is_phone(&self) -> bool {
        self.server == "s.whatsapp.net"
    }
    pub fn is_lid(&self) -> bool {
        self.server == "lid"
    }
    pub fn is_group(&self) -> bool {
        self.server == "g.us"
    }
    /// Status posts and channels: not chats.
    pub fn is_broadcast(&self) -> bool {
        self.server == "broadcast" || self.server == "newsletter"
    }
}

impl fmt::Display for Jid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.device {
            0 => write!(f, "{}@{}", self.user, self.server),
            device => write!(f, "{}:{device}@{}", self.user, self.server),
        }
    }
}

impl FromStr for Jid {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        let parts = text.split_once('@').filter(|(_, server)| !server.is_empty() && !server.contains('@'));
        let Some((left, server)) = parts else { bail!("not a WhatsApp address: {text:?}") };
        // `user_agent:device`: the agent part is an old leftover and never needed.
        let (name, device) = left.split_once(':').map_or((left, Ok(0)), |(name, device)| (name, device.parse()));
        let user = name.split('_').next().unwrap_or(name);
        if user.is_empty() || text.contains(char::is_whitespace) {
            bail!("not a WhatsApp address: {text:?}");
        }
        Ok(Self::new(user, server, device?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_addresses() {
        for text in ["911234567890@s.whatsapp.net", "911234567890:3@s.whatsapp.net", "123@lid", "1-2@g.us"] {
            assert_eq!(text.parse::<Jid>().unwrap().to_string(), text);
        }
        assert_eq!("9_1:2@c.us".parse::<Jid>().unwrap().bare().to_string(), "9@s.whatsapp.net");
        for bad in ["", "x", "@lid", "a@", "a@b@c", "a b@lid", "a:x@lid"] {
            assert!(bad.parse::<Jid>().is_err(), "{bad:?}");
        }
    }
}
