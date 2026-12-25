//! Chats and messages in SQLite.
use crate::{
    describe::{content, context, describe},
    protocol::{
        jid::Jid,
        keys::SETTINGS,
        message::open_edit,
        proto::{
            Message, MessageKey, WebMessageInfo,
            message::{
                ProtocolMessage, ReactionMessage, protocol_message::Type, secret_encrypted_message::SecretEncType,
            },
            message_association::AssociationType,
        },
    },
};
use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use prost::Message as _;
use rusqlite::{
    Connection, OptionalExtension, Params, Row, ToSql,
    functions::FunctionFlags,
    params, params_from_iter,
    types::{Assign, FromSql, FromSqlError, FromSqlResult, Value, ValueRef},
};
use serde::Serialize;
use std::{collections::HashSet, ops::Not, path::Path};

// The same tables as version 1, so that an existing messages.db keeps working. Two are new: `timers`, how long messages
// stay in a chat and since when that is so, and `reacted`, when somebody last changed their reaction to a message.
const SCHEMA: &str = "
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
  CREATE TABLE IF NOT EXISTS lids (lid TEXT PRIMARY KEY, pn TEXT UNIQUE);
  CREATE TABLE IF NOT EXISTS contacts (jid TEXT PRIMARY KEY, name TEXT, notify TEXT);
  CREATE TABLE IF NOT EXISTS chats (jid TEXT PRIMARY KEY, name TEXT, ts INTEGER DEFAULT 0, unread INTEGER DEFAULT 0, archived INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS messages (
    chat TEXT, id TEXT, ts INTEGER, sender TEXT, from_me INTEGER, kind TEXT, text TEXT,
    reply_to TEXT, edited INTEGER DEFAULT 0, raw BLOB, PRIMARY KEY (chat, id));
  CREATE INDEX IF NOT EXISTS messages_ts ON messages (chat, ts);
  CREATE TABLE IF NOT EXISTS reactions (chat TEXT, id TEXT, sender TEXT, emoji TEXT, PRIMARY KEY (chat, id, sender));
  CREATE TABLE IF NOT EXISTS timers (chat TEXT PRIMARY KEY, seconds INTEGER, since INTEGER);
  CREATE TABLE IF NOT EXISTS reacted (chat TEXT, id TEXT, sender TEXT, ts INTEGER, PRIMARY KEY (chat, id, sender));
";

/// A message to store.
pub struct Incoming<'a> {
    pub chat: &'a Jid,
    pub sender: &'a Jid,
    pub from_me: bool,
    pub id: &'a str,
    pub ts: u64,
    pub push_name: Option<&'a str>,
    pub message: &'a Message,
}

pub struct Found {
    pub jid: Jid,
    pub name: String,
    pub phone: Option<String>,
    /// The query is the full name the user saved, or a group's name. Names people chose themselves never count.
    pub exact: bool,
}

/// The original of a stored message, needed to quote or resend it.
pub struct Original {
    pub sender: Jid,
    pub from_me: bool,
    pub message: Message,
}

#[derive(Default)]
pub struct Search<'a> {
    pub chat: Option<&'a Jid>,
    pub query: Option<&'a str>,
    /// See `Store::place`.
    pub before: Option<(i64, i64)>,
    pub limit: u32,
}

#[derive(Serialize)]
pub struct ChatRow {
    pub jid: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Not::not")]
    pub group: bool,
    pub unread: i64,
    #[serde(skip_serializing_if = "Not::not")]
    pub archived: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
}

#[derive(Serialize)]
pub struct MessageRow {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    pub from: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Not::not")]
    pub edited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reactions: Option<String>,
}

impl ToSql for Jid {
    fn to_sql(&self, target: Assign<'_>) -> rusqlite::Result<()> {
        self.to_string().to_sql(target)
    }
}
impl FromSql for Jid {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        value.as_str()?.parse().map_err(|error: anyhow::Error| FromSqlError::Other(error.into()))
    }
}

/// Local time, e.g. 2026-12-24 21:26:00
fn when(ts: i64) -> Option<String> {
    let time = Local.timestamp_opt(ts, 0).single().filter(|_| ts != 0)?;
    Some(time.format("%Y-%m-%d %H:%M:%S").to_string())
}

fn clip(text: &str, length: usize) -> String {
    match text.char_indices().nth(length) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.into(),
    }
}

/// Emoji or nothing. Reactions are shown next to names, so their text must not be able to pass for a name or number.
fn is_emoji(text: &str) -> bool {
    let chars: Vec<_> = text.chars().filter(|c| *c != '\u{fe0f}').collect();
    let fits = |(i, c): (usize, &char)| match c {
        '0'..='9' | '#' | '*' => chars.get(i + 1) == Some(&'\u{20e3}'), // only as a key, like 1️⃣
        '\u{200d}' | '\u{20e3}' | '\u{e0020}'..='\u{e007f}' // what joins several into one
        | '©' | '®' | '‼' | '⁉' | '™' | 'ℹ' | 'Ⓜ' | '〰' | '〽' | '㊗' | '㊙' | '🅰' | '🅱' | '🅾' | '🅿' | '🆎'
        | '🆑'..='🆚' | '\u{1f1e6}'..='\u{1f1ff}' // flags
        | '\u{2190}'..='\u{21ff}' | '\u{2300}'..='\u{23ff}' | '\u{25a0}'..='\u{2775}' | '\u{2794}'..='\u{27bf}'
        | '\u{2900}'..='\u{297f}' | '\u{2b00}'..='\u{2bff}' | '\u{1f000}'..='\u{1f0ff}'
        | '\u{1f200}'..='\u{1faff}' => true,
        _ => false,
    };
    text.chars().count() <= 16 && chars.iter().enumerate().all(fits)
}

pub struct Store {
    db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(SETTINGS)?;
        db.execute_batch(SCHEMA)?;
        // SQLite itself ignores case only for A to Z.
        db.create_scalar_function("contains_upper", 2, FunctionFlags::SQLITE_UTF8, |args| {
            let (text, query) = (args.get_raw(0).as_str_or_null()?, args.get_raw(1).as_str()?);
            Ok(text.is_some_and(|text| text.to_uppercase().contains(query)))
        })?;
        Ok(Self { db })
    }

    fn run(&self, sql: &str, args: impl Params) -> Result<usize> {
        Ok(self.db.prepare_cached(sql)?.execute(args)?)
    }
    fn all<T>(
        &self,
        sql: &str,
        args: impl Params,
        read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        Ok(self.db.prepare_cached(sql)?.query_map(args, read)?.collect::<rusqlite::Result<_>>()?)
    }
    /// The first column of the first row.
    fn one<T: FromSql>(&self, sql: &str, args: impl Params) -> Result<Option<T>> {
        Ok(self.db.prepare_cached(sql)?.query_row(args, |row| row.get(0)).optional()?)
    }
    /// All or nothing. Inside another one it is simply part of that.
    fn tx<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        if !self.db.is_autocommit() {
            return work();
        }
        let tx = self.db.unchecked_transaction()?; // rolls back when dropped
        let done = work()?;
        tx.commit()?;
        Ok(done)
    }

    // ---- who is who ----

    /// Remembers whose data this is, and wipes it if a different account gets linked.
    pub fn set_me(&self, phone: &Jid, lid: Option<&Jid>) -> Result<()> {
        let phone = phone.bare();
        self.tx(|| {
            // Someone who got a new number keeps their LID, and is still the same account.
            let same_lid = self.me()?.is_some_and(|me| me.is_lid() && lid.is_some_and(|lid| lid.bare() == me));
            if self.my_number()?.is_some_and(|old| old != phone) && !same_lid {
                for table in ["lids", "contacts", "chats", "messages", "reactions", "timers", "reacted"] {
                    self.run(&format!("DELETE FROM {table}"), [])?;
                }
            }
            self.run("INSERT OR REPLACE INTO meta VALUES ('me', ?)", [&phone])?;
            self.save_contact(&phone, None, None)?; // so that "Me" can be found before there is a chat with ourselves
            lid.map_or(Ok(()), |lid| self.learn(lid, &phone))
        })
    }
    fn my_number(&self) -> Result<Option<Jid>> {
        self.one("SELECT value FROM meta WHERE key = 'me'", [])
    }
    pub fn me(&self) -> Result<Option<Jid>> {
        self.my_number()?.map(|me| self.canon(&me)).transpose()
    }

    /// WhatsApp names one person by phone number or by "LID". The LID is used once it is known. Drops the device part.
    pub fn canon(&self, jid: &Jid) -> Result<Jid> {
        let jid = jid.bare();
        let lid = if jid.is_phone() { self.one("SELECT lid FROM lids WHERE pn = ?", [&jid])? } else { None };
        Ok(lid.unwrap_or(jid))
    }

    /// Records that two addresses are the same person, in either order, and merges their data.
    pub fn learn(&self, a: &Jid, b: &Jid) -> Result<()> {
        let (a, b) = (a.bare(), b.bare());
        let (lid, phone) = if a.is_lid() { (a, b) } else { (b, a) };
        if !lid.is_lid() || !phone.is_phone() || self.phone_jid(&lid)?.as_ref() == Some(&phone) {
            return Ok(());
        }
        self.tx(|| {
            let both = [&lid, &phone];
            self.run("DELETE FROM lids WHERE lid = ?1 OR pn = ?2", both)?;
            self.run("INSERT INTO lids VALUES (?1, ?2)", both)?;
            self.run("UPDATE OR IGNORE messages SET chat = ?1 WHERE chat = ?2", both)?;
            self.run("DELETE FROM messages WHERE chat = ?", [&phone])?;
            self.run("UPDATE messages SET sender = ?1 WHERE sender = ?2", both)?;
            for table in ["reactions", "reacted"] {
                self.run(&format!("UPDATE OR IGNORE {table} SET chat = ?1 WHERE chat = ?2"), both)?;
                self.run(&format!("UPDATE OR IGNORE {table} SET sender = ?1 WHERE sender = ?2"), both)?;
                self.run(&format!("DELETE FROM {table} WHERE chat = ?1 OR sender = ?1"), [&phone])?;
            }
            self.run(
                "INSERT INTO chats SELECT ?1, name, ts, unread, archived FROM chats WHERE jid = ?2 ON CONFLICT (jid) DO UPDATE SET
                name = COALESCE(excluded.name, name), ts = MAX(ts, excluded.ts), unread = unread + excluded.unread, archived = excluded.archived",
                both,
            )?;
            self.run("DELETE FROM chats WHERE jid = ?", [&phone])?;
            self.run(
                "INSERT INTO contacts SELECT ?1, name, notify FROM contacts WHERE jid = ?2 ON CONFLICT (jid) DO UPDATE SET
                name = COALESCE(excluded.name, name), notify = COALESCE(excluded.notify, notify)",
                both,
            )?;
            self.run("DELETE FROM contacts WHERE jid = ?", [&phone])?;
            self.run(
                "INSERT INTO timers SELECT ?1, seconds, since FROM timers WHERE chat = ?2 ON CONFLICT (chat) DO UPDATE SET
                seconds = excluded.seconds, since = excluded.since WHERE excluded.since > since",
                both,
            )?;
            self.run("DELETE FROM timers WHERE chat = ?", [&phone])?;
            Ok(())
        })
    }

    /// The other direction of `canon`: a person's phone-number address, if known.
    pub fn phone_jid(&self, jid: &Jid) -> Result<Option<Jid>> {
        let jid = jid.bare();
        if jid.is_phone() { Ok(Some(jid)) } else { self.one("SELECT pn FROM lids WHERE lid = ?", [&jid]) }
    }

    // ---- writing what WhatsApp sends ----

    /// `name` is one the user saved, `notify` one the person chose.
    pub fn save_contact(&self, jid: &Jid, name: Option<&str>, notify: Option<&str>) -> Result<()> {
        let known = |text: Option<&str>| text.filter(|text| !text.is_empty()).map(str::to_owned);
        self.run(
            "INSERT INTO contacts VALUES (?, ?, ?) ON CONFLICT (jid) DO UPDATE SET
            name = COALESCE(excluded.name, name), notify = COALESCE(excluded.notify, notify)",
            params![self.canon(jid)?, known(name), known(notify)],
        )?;
        Ok(())
    }

    /// Stores a message, or applies it when it is an edit, a delete or a reaction. Resent copies change nothing.
    pub fn message(&self, incoming: &Incoming<'_>) -> Result<()> {
        let chat = self.canon(incoming.chat)?;
        let me = if incoming.from_me { self.me()? } else { None };
        let sender = me.map_or_else(|| self.canon(incoming.sender), Ok)?;
        let content = content(incoming.message);
        self.tx(|| {
            self.keep_timer(&chat, incoming)?;
            let opened = self.open_edit(&chat, &sender, content)?;
            let changed = if let Some(change) = opened.as_ref().or(content.protocol_message.as_deref()) {
                self.change(&chat, &sender, incoming, change)?
            } else if let Some(reaction) = &content.reaction_message {
                self.react(&chat, &sender, incoming.ts, reaction)?
            } else {
                self.insert(&chat, &sender, incoming)?
            };
            // Answering from any device means that the chat was read up to then. The answer can arrive late.
            if changed && incoming.from_me {
                self.run(
                    "UPDATE chats SET unread = MIN(unread, (SELECT COUNT(*) FROM messages WHERE chat = ?1 AND NOT from_me AND ts > ?2)) WHERE jid = ?1",
                    params![chat, i64::try_from(incoming.ts).unwrap_or(0)],
                )?;
            }
            Ok(())
        })
    }

    /// Every message in a disappearing chat carries the timer and the time it was set. The newest counts.
    fn keep_timer(&self, chat: &Jid, incoming: &Incoming<'_>) -> Result<()> {
        let ts = i64::try_from(incoming.ts).unwrap_or(0);
        let (seconds, since) = if let Some(change) = &content(incoming.message).protocol_message {
            // Compared as a number, see `change`.
            if ![Type::EphemeralSetting, Type::EphemeralSyncResponse].iter().any(|&t| change.r#type == Some(t as i32)) {
                return Ok(());
            }
            (change.ephemeral_expiration(), change.ephemeral_setting_timestamp.unwrap_or(ts))
        } else {
            let Some(context) = context(incoming.message) else { return Ok(()) };
            (context.expiration(), context.ephemeral_setting_timestamp())
        };
        if seconds > 0 || since > 0 {
            self.run(
                "INSERT INTO timers VALUES (?, ?, ?) ON CONFLICT (chat) DO UPDATE SET
                seconds = excluded.seconds, since = excluded.since WHERE excluded.since >= since",
                params![chat, seconds, since.clamp(0, ts)],
            )?;
        }
        Ok(())
    }

    /// How many seconds messages stay in a chat, and since when that is so (0 if unknown). None if they stay for good.
    pub fn timer(&self, chat: &Jid) -> Result<Option<(u32, i64)>> {
        let sql = "SELECT seconds, since FROM timers WHERE chat = ? AND seconds > 0";
        Ok(self.all(sql, [self.canon(chat)?], |row| Ok((row.get(0)?, row.get(1)?)))?.pop())
    }

    fn insert(&self, chat: &Jid, sender: &Jid, incoming: &Incoming<'_>) -> Result<bool> {
        let &Incoming { from_me, id, message, .. } = incoming;
        let Some(info) = describe(message).filter(|_| !id.is_empty()) else { return Ok(false) };
        if self.repeats(chat, sender, message)? {
            return Ok(false);
        }
        let ts = i64::try_from(incoming.ts).unwrap_or(0);
        if !from_me && incoming.push_name.is_some() {
            self.save_contact(sender, None, incoming.push_name)?;
        }
        // The message itself can still come after we had given up on it.
        let filled = "UPDATE messages SET kind = ?, text = ?, reply_to = ?, raw = ? WHERE chat = ? AND id = ? AND sender = ? AND kind = 'unsupported'";
        let raw = raw(chat, sender, incoming);
        if info.kind != "unsupported"
            && self.run(filled, params![info.kind, info.text, info.reply_to, raw, chat, id, sender])? > 0
        {
            return Ok(true);
        }
        // A resent copy must not undo an edit or a delete that was already applied.
        let new = self.run(
            "INSERT OR IGNORE INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
            params![chat, id, ts, sender, from_me, info.kind, info.text, info.reply_to, raw],
        )? > 0;
        if new {
            self.run(
                "INSERT INTO chats (jid, ts, unread) VALUES (?, ?, ?) ON CONFLICT (jid) DO UPDATE SET
                ts = MAX(ts, excluded.ts), unread = unread + excluded.unread",
                params![chat, ts, !from_me],
            )?;
        }
        Ok(new)
    }

    /// True for the second copy of an HD photo and the like, when the message it belongs to is there.
    fn repeats(&self, chat: &Jid, sender: &Jid, message: &Message) -> Result<bool> {
        let context = message.message_context_info.as_ref();
        let Some(association) = context.and_then(|context| context.message_association.as_ref()) else {
            return Ok(false);
        };
        let known = association.association_type.is_some_and(|kind| AssociationType::try_from(kind).is_ok());
        let parent = association.parent_message_key.as_ref().and_then(|key| key.id.as_deref());
        let sql = "SELECT 1 FROM messages WHERE chat = ? AND id = ? AND sender = ? AND kind <> 'unsupported'";
        Ok(known && self.one::<i64>(sql, params![chat, parent, sender])?.is_some())
    }

    /// The edit inside an encrypted one, if there is one and it can be read.
    fn open_edit(&self, chat: &Jid, sender: &Jid, content: &Message) -> Result<Option<ProtocolMessage>> {
        let Some(sealed) = &content.secret_encrypted_message else { return Ok(None) };
        let id = sealed.target_message_key.as_ref().and_then(|key| key.id.as_deref());
        let (Some(id), true) = (id, sealed.secret_enc_type == Some(SecretEncType::MessageEdit as i32)) else {
            return Ok(None);
        };
        let Some(secret) = self.secret(chat, id, sender)? else { return Ok(None) };
        let author: Vec<_> = [Some(sender.clone()), self.phone_jid(sender)?].into_iter().flatten().collect();
        Ok(open_edit(sealed, &secret, &author))
    }

    fn kept(&self, sql: &str, args: impl Params) -> Result<Option<WebMessageInfo>> {
        let raw = self.one::<Option<Vec<u8>>>(sql, args)?.flatten();
        Ok(raw.and_then(|raw| WebMessageInfo::decode(&*raw).ok()))
    }

    /// What later edits of a message are encrypted with. Only for the one who wrote it.
    fn secret(&self, chat: &Jid, id: &str, sender: &Jid) -> Result<Option<Vec<u8>>> {
        let sql = "SELECT raw FROM messages WHERE chat = ? AND id = ? AND sender = ?";
        let message = self.kept(sql, params![chat, id, sender])?.and_then(|kept| kept.message);
        let secret = |message: &Message| message.message_context_info.as_ref()?.message_secret.clone();
        Ok(message.and_then(|message| secret(&message).or_else(|| secret(content(&message)))))
    }

    /// An edit or a delete. The id in it can be any id, so it only counts for messages its sender wrote in this chat.
    fn change(&self, chat: &Jid, sender: &Jid, incoming: &Incoming<'_>, change: &ProtocolMessage) -> Result<bool> {
        let Some(id) = change.key.as_ref().and_then(|key| key.id.as_deref()) else { return Ok(false) };
        // Compared as a number: the generated accessor reads a missing or unknown type as "delete".
        // A change can overtake its message, or belong to one from before we were linked. It then leaves a row of its own,
        // which the late message does not replace. Not in groups, where members could hide each other's messages this way.
        let may_add = !chat.is_group();
        if change.r#type == Some(Type::Revoke as i32) {
            let changed = self.run(
                "UPDATE messages SET kind = 'deleted', text = '[deleted]', raw = NULL WHERE chat = ? AND id = ? AND sender = ?",
                params![chat, id, sender],
            )?;
            let added = "INSERT OR IGNORE INTO messages (chat, id, ts, sender, from_me, kind, text) VALUES (?, ?, ?, ?, ?, 'deleted', '[deleted]')";
            let ts = i64::try_from(incoming.ts).unwrap_or(0);
            Ok(changed > 0 || may_add && self.run(added, params![chat, id, ts, sender, incoming.from_me])? > 0)
        } else if change.r#type == Some(Type::MessageEdit as i32) {
            let Some(mut message) = change.edited_message.as_deref().cloned() else { return Ok(false) };
            let Some(info) = describe(&message) else { return Ok(false) };
            // An edit we could not read at first comes again, maybe after a newer one.
            let last = "SELECT raw FROM messages WHERE chat = ? AND id = ? AND sender = ? AND edited";
            let last = self.kept(last, params![chat, id, sender])?;
            if last.is_some_and(|last| last.message_timestamp() > incoming.ts) {
                return Ok(false);
            }
            // The next edit is encrypted with the secret of the original as well.
            if let Some(secret) = self.secret(chat, id, sender)? {
                message.message_context_info.get_or_insert_default().message_secret = Some(secret);
            }
            let edited = Incoming { id, message: &message, ..*incoming };
            let added = may_add && self.insert(chat, sender, &edited)?;
            let changed = self.run(
                "UPDATE messages SET text = ?, edited = 1, raw = ? WHERE chat = ? AND id = ? AND sender = ? AND kind <> 'deleted'",
                params![info.text, raw(chat, sender, &edited), chat, id, sender],
            )?;
            Ok(added || changed > 0)
        } else {
            Ok(false)
        }
    }

    /// The message can still be on its way, so the reaction is kept without it as well.
    fn react(&self, chat: &Jid, sender: &Jid, ts: u64, reaction: &ReactionMessage) -> Result<bool> {
        let Some(id) = reaction.key.as_ref().and_then(|key| key.id.as_deref()) else { return Ok(false) };
        if !is_emoji(reaction.text()) {
            return Ok(false);
        }
        let newest = self.run(
            "INSERT INTO reacted VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET ts = excluded.ts
            WHERE excluded.ts >= ts",
            params![chat, id, sender, i64::try_from(ts).unwrap_or(0)],
        )? > 0;
        if !newest {
            return Ok(false);
        }
        let changed = match reaction.text() {
            "" => {
                self.run("DELETE FROM reactions WHERE chat = ? AND id = ? AND sender = ?", params![chat, id, sender])?
            }
            emoji => self.run(
                "INSERT OR REPLACE INTO reactions VALUES (?, ?, ?, ?)",
                params![chat, id, sender, emoji],
            )?,
        };
        Ok(changed > 0)
    }

    pub fn mark_read(&self, chat: &Jid) -> Result<()> {
        self.run("UPDATE chats SET unread = 0 WHERE jid = ?", [self.canon(chat)?])?;
        Ok(())
    }

    // ---- reading ----

    pub fn count_chats(&self) -> Result<i64> {
        Ok(self.one("SELECT COUNT(*) FROM chats", [])?.unwrap_or(0))
    }
    pub fn count_messages(&self) -> Result<i64> {
        Ok(self.one("SELECT COUNT(*) FROM messages", [])?.unwrap_or(0))
    }
    pub fn has_chat(&self, chat: &Jid) -> Result<bool> {
        Ok(self.one::<i64>("SELECT 1 FROM chats WHERE jid = ?", [self.canon(chat)?])?.is_some())
    }

    /// The phone number as `+911234567890`.
    pub fn phone(&self, jid: &Jid) -> Result<Option<String>> {
        Ok(self.phone_jid(jid)?.map(|phone| format!("+{}", phone.user)))
    }

    /// The name the user saved and the name the person chose.
    fn contact(&self, jid: &Jid) -> Result<(Option<String>, Option<String>)> {
        let names =
            self.all("SELECT name, notify FROM contacts WHERE jid = ?", [jid], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(names.into_iter().next().unwrap_or_default())
    }

    /// What to call someone. A name they chose themselves starts with `~`, as in WhatsApp: it proves nothing.
    pub fn name(&self, jid: &Jid) -> Result<String> {
        if self.me()?.as_ref() == Some(jid) {
            return Ok("Me".into());
        }
        let (saved, chosen) = self.contact(jid)?;
        let chat = || self.one::<Option<String>>("SELECT name FROM chats WHERE jid = ?", [jid]);
        let chosen =
            chosen.map(|name| format!("~{}", clip(&name.split_whitespace().collect::<Vec<_>>().join(" "), 40)));
        if let Some(name) = saved.or(chat()?.flatten()).or(chosen) {
            return Ok(name);
        }
        Ok(self.phone(jid)?.unwrap_or_else(|| jid.to_string()))
    }

    /// Every person and group whose name or number contains `query`.
    pub fn find(&self, query: &str) -> Result<Vec<Found>> {
        let (me, query) = (self.me()?, query.trim().to_lowercase());
        let is_number = query.chars().all(|c| c.is_ascii_digit() || c.is_whitespace() || "+()-".contains(c));
        let digits: String = query.chars().filter(|c| is_number && c.is_ascii_digit()).collect();
        let everyone: Vec<Jid> = self.all(
            "SELECT jid, MAX(ts) t FROM (SELECT jid, ts FROM chats UNION ALL SELECT jid, 0 FROM contacts) GROUP BY jid ORDER BY t DESC",
            [],
            |row| row.get(0),
        )?;
        let mut found = Vec::new();
        for jid in everyone {
            let (name, phone, (saved, chosen)) = (self.name(&jid)?, self.phone(&jid)?, self.contact(&jid)?);
            let named = [Some(&name), chosen.as_ref()].into_iter().flatten().any(|n| n.to_lowercase().contains(&query));
            let numbered = !digits.is_empty() && phone.as_ref().is_some_and(|phone| phone.contains(&digits));
            // People choose their own display name, so only a name the user saved (or a group's name) can count as exact.
            let trusted = if jid.is_group() || me.as_ref() == Some(&jid) { Some(&name) } else { saved.as_ref() };
            let exact = trusted.is_some_and(|name| name.to_lowercase() == query);
            if named || numbered {
                found.push(Found { jid, name, phone, exact });
            }
        }
        Ok(found)
    }

    pub fn chats(&self, query: Option<&str>, unread_only: bool, limit: u32) -> Result<Vec<ChatRow>> {
        let matches: Option<HashSet<Jid>> = query
            .map(|query| anyhow::Ok(self.find(query)?.into_iter().map(|found| found.jid).collect()))
            .transpose()?;
        let rows = self.all(
            "SELECT jid, ts, unread, archived FROM chats WHERE unread > 0 OR NOT ? ORDER BY ts DESC",
            [unread_only],
            |row| Ok((row.get::<_, Jid>(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let wanted = rows.into_iter().filter(|(jid, ..)| matches.as_ref().is_none_or(|matches| matches.contains(jid)));
        wanted
            .take(limit as usize)
            .map(|(jid, ts, unread, archived)| {
                Ok(ChatRow {
                    name: self.name(&jid)?,
                    phone: self.phone(&jid)?,
                    group: jid.is_group(),
                    unread,
                    archived,
                    time: when(ts),
                    last: self.last(&jid)?,
                    jid: jid.to_string(),
                })
            })
            .collect()
    }

    fn last(&self, chat: &Jid) -> Result<Option<String>> {
        let last = self.messages(&Search { chat: Some(chat), limit: 1, ..Search::default() })?.pop();
        Ok(last.map(|last| format!("{}: {}", last.from, clip(&last.text, 120))))
    }

    /// Where a message stands among the others: its time, and its row to tell it from those of the same second. Rows
    /// count from 1, so 0 stands before all of them.
    pub fn place(&self, chat: &Jid, id: &str) -> Result<Option<(i64, i64)>> {
        let sql = "SELECT ts, rowid FROM messages WHERE chat = ? AND id = ?";
        Ok(self.all(sql, params![self.canon(chat)?, id], |row| Ok((row.get(0)?, row.get(1)?)))?.pop())
    }

    /// The newest messages that match, oldest first.
    pub fn messages(&self, search: &Search<'_>) -> Result<Vec<MessageRow>> {
        let (mut filter, mut args) = (String::from("1"), Vec::<Value>::new());
        if let Some(chat) = search.chat {
            filter += " AND chat = ?";
            args.push(self.canon(chat)?.to_string().into());
        }
        if let Some((ts, row)) = search.before {
            filter += " AND (ts, rowid) < (?, ?)";
            args.extend([ts.into(), row.into()]);
        }
        // shortcut: this reads the whole table, switch to an FTS5 index if search gets slow (roughly 1M+ messages)
        if let Some(query) = search.query {
            filter += " AND contains_upper(text, ?)";
            args.push(query.to_uppercase().into());
        }
        args.push(search.limit.into());
        let sql = format!(
            "SELECT id, ts, chat, sender, from_me, kind, text, reply_to, edited FROM messages WHERE {filter} ORDER BY ts DESC, rowid DESC LIMIT ?"
        );
        let rows = self.all(&sql, params_from_iter(args), |row| {
            let (chat, sender, from_me): (Jid, Jid, bool) = (row.get(2)?, row.get(3)?, row.get(4)?);
            let kind: String = row.get(5)?;
            let message = MessageRow {
                id: row.get(0)?,
                time: when(row.get(1)?),
                chat: None,
                from: "Me".into(),
                text: row.get(6)?,
                media: ["image", "video", "ptv", "audio", "document", "sticker"].contains(&&*kind).then_some(kind),
                reply_to: row.get(7)?,
                edited: row.get(8)?,
                reactions: None,
            };
            Ok((message, chat, (!from_me).then_some(sender)))
        })?;
        rows.into_iter()
            .rev()
            .map(|(mut message, chat, sender)| {
                if let Some(sender) = sender {
                    message.from = self.name(&sender)?;
                }
                if search.chat.is_none() {
                    message.chat = Some(self.name(&chat)?);
                }
                message.reactions = self.reactions(&chat, &message.id)?;
                Ok(message)
            })
            .collect()
    }

    fn reactions(&self, chat: &Jid, id: &str) -> Result<Option<String>> {
        let rows =
            self.all("SELECT sender, emoji FROM reactions WHERE chat = ? AND id = ?", params![chat, id], |row| {
                Ok((row.get::<_, Jid>(0)?, row.get::<_, String>(1)?))
            })?;
        let named = rows.iter().map(|(sender, emoji)| Ok(format!("{emoji} {}", self.name(sender)?)));
        let named: Vec<_> = named.collect::<Result<_>>()?;
        Ok((!named.is_empty()).then(|| named.join(", ")))
    }

    /// The original WhatsApp message.
    pub fn original(&self, id: &str, chat: &Jid) -> Result<Original> {
        let mut found = self.all(
            "SELECT sender, from_me, raw FROM messages WHERE id = ? AND chat = ?",
            params![id, self.canon(chat)?],
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, Option<Vec<u8>>>(2)?)),
        )?;
        let (sender, from_me, raw) = found.pop().with_context(|| format!("No message with id {id} in that chat."))?;
        let raw = WebMessageInfo::decode(&*raw.context("That message was deleted.")?);
        let message =
            raw.ok().and_then(|raw| raw.message).with_context(|| format!("Stored message {id} is damaged."))?;
        Ok(Original { sender, from_me, message })
    }
}

/// The form in which `messages.raw` keeps a message, the same as in version 1.
fn raw(chat: &Jid, sender: &Jid, incoming: &Incoming<'_>) -> Vec<u8> {
    let info = WebMessageInfo {
        key: MessageKey {
            remote_jid: Some(chat.to_string()),
            from_me: Some(incoming.from_me),
            id: Some(incoming.id.into()),
            participant: chat.is_group().then(|| sender.to_string()),
        },
        message: Some(incoming.message.clone()),
        message_timestamp: Some(incoming.ts),
        push_name: incoming.push_name.map(Into::into),
    };
    info.encode_to_vec()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::protocol::{
        codec::tests::unhex,
        proto::{
            ContextInfo,
            message::{
                AudioMessage, DocumentMessage, ExtendedTextMessage, FutureProofMessage, Ignored, ImageMessage,
                LocationMessage, PollCreationMessage, poll_creation_message,
            },
        },
    };
    use serde_json::from_str;

    pub const PN: &str = "919000000001@s.whatsapp.net";
    pub const LID: &str = "555@lid";
    pub const GROUP: &str = "120363@g.us";
    pub const BOSS: &str = "919000000003@s.whatsapp.net";
    const ME: &str = "919999999999@s.whatsapp.net";

    pub fn jid(text: &str) -> Jid {
        text.parse().unwrap()
    }
    pub fn text(text: &str) -> Message {
        Message { conversation: Some(text.into()), ..Message::default() }
    }
    pub fn poll() -> Message {
        let option = |name: &str| poll_creation_message::Option { option_name: Some(name.into()) };
        let poll = PollCreationMessage {
            name: Some("When?".into()),
            options: vec![option("Sat"), option("Sun")],
            context_info: None,
        };
        Message { poll_creation_message_v3: Some(poll.into()), ..Message::default() }
    }
    pub fn reply(text: &str, to: &str) -> Message {
        let context = ContextInfo { stanza_id: Some(to.into()), ..ContextInfo::default() };
        let body = ExtendedTextMessage { text: Some(text.into()), context_info: Some(context.into()) };
        Message { extended_text_message: Some(body.into()), ..Message::default() }
    }
    pub fn document(name: &str, caption: &str) -> Message {
        let body = DocumentMessage {
            file_name: Some(name.into()),
            caption: Some(caption.into()),
            ..DocumentMessage::default()
        };
        Message { document_message: Some(body.into()), ..Message::default() }
    }
    fn key(id: &str) -> Option<MessageKey> {
        Some(MessageKey { id: Some(id.into()), ..MessageKey::default() })
    }
    fn protocol(id: &str, kind: Option<i32>, edited: Option<Message>) -> Message {
        let change = ProtocolMessage {
            key: key(id),
            r#type: kind,
            edited_message: edited.map(Box::new),
            ..ProtocolMessage::default()
        };
        Message { protocol_message: Some(change.into()), ..Message::default() }
    }
    pub fn delete(id: &str) -> Message {
        protocol(id, Some(0), None)
    }
    pub fn edit(id: &str, new: &str) -> Message {
        protocol(id, Some(14), Some(text(new)))
    }
    pub fn reaction(id: &str, emoji: &str) -> Message {
        let reaction = ReactionMessage { key: key(id), text: Some(emoji.into()) };
        Message { reaction_message: Some(reaction), ..Message::default() }
    }

    /// A message from `sender` in `chat`. "me" as the sender means we wrote it on another device.
    pub fn arrive(store: &Store, id: &str, (chat, sender): (&str, &str), ts: u64, message: &Message) {
        let from_me = sender == "me";
        let (chat, sender) = (jid(chat), jid(if from_me { ME } else { sender }));
        store.message(&Incoming { chat: &chat, sender: &sender, from_me, id, ts, push_name: None, message }).unwrap();
    }

    /// Group names come with a later milestone. Until then only data from version 1 has them.
    pub fn name_group(store: &Store, jid: &Jid, name: &str) {
        let sql = "INSERT INTO chats (jid, name) VALUES (?1, ?2) ON CONFLICT (jid) DO UPDATE SET name = ?2";
        store.run(sql, params![jid, name]).unwrap();
    }

    /// Two similar contacts and one message.
    pub fn seeded() -> Store {
        let store = Store::open(Path::new(":memory:")).unwrap();
        store.set_me(&jid("919999999999:3@s.whatsapp.net"), None).unwrap();
        store.save_contact(&jid(PN), Some("Priya"), None).unwrap();
        store.save_contact(&jid("919000000002@s.whatsapp.net"), Some("Priya Work"), None).unwrap();
        arrive(&store, "A", (PN, PN), 1000, &text("lunch at 100%?"));
        store
    }
    fn read(store: &Store, chat: &str) -> Vec<MessageRow> {
        store.messages(&Search { chat: Some(&jid(chat)), limit: 10, ..Search::default() }).unwrap()
    }
    fn texts(store: &Store, chat: &str) -> Vec<String> {
        read(store, chat).into_iter().map(|message| message.text).collect()
    }
    fn unread(store: &Store, chat: &str) -> i64 {
        store.one("SELECT unread FROM chats WHERE jid = ?", [jid(chat)]).unwrap().unwrap()
    }

    #[test]
    fn a_phone_number_chat_and_its_lid_chat_merge_into_one() {
        let store = seeded();
        arrive(&store, "R", (PN, PN), 1000, &reaction("A", "👍"));
        arrive(&store, "B", (LID, LID), 1001, &text("second"));
        assert_eq!(store.count_chats().unwrap(), 2);
        store.learn(&jid(PN), &jid(LID)).unwrap();
        for chat in [PN, LID] {
            let got = read(&store, chat);
            let short: Vec<_> = got.iter().map(|m| (&*m.id, &*m.from, m.reactions.as_deref())).collect();
            assert_eq!(short, [("A", "Priya", Some("👍 Priya")), ("B", "Priya", None)]);
        }
        assert_eq!(store.count_chats().unwrap(), 1);
        assert_eq!(unread(&store, LID), 2);
        assert_eq!(store.phone(&jid(LID)).unwrap().unwrap(), "+919000000001");
        assert_eq!(store.canon(&jid("919000000001:7@s.whatsapp.net")).unwrap(), jid(LID));
        // The author can still delete what was stored under the other address.
        arrive(&store, "X", (PN, PN), 1002, &delete("A"));
        assert_eq!(texts(&store, LID), ["[deleted]", "second"]);
    }

    #[test]
    fn edits_deletes_reactions_and_resent_copies() {
        let store = seeded();
        let wrapped = FutureProofMessage { message: Some(Box::new(edit("A", "dinner"))) };
        let wrapped = Message { edited_message: Some(wrapped.into()), ..Message::default() };
        arrive(&store, "E", (PN, PN), 1001, &wrapped);
        arrive(&store, "R", (PN, PN), 1002, &reaction("A", "👍"));
        arrive(&store, "A", (PN, PN), 1000, &text("lunch"));
        let [message] = &read(&store, PN)[..] else { panic!("one message expected") };
        assert_eq!((&*message.text, message.edited, message.reactions.as_deref()), ("dinner", true, Some("👍 Priya")));

        arrive(&store, "R", (PN, PN), 1003, &reaction("A", ""));
        arrive(&store, "D", (PN, PN), 1004, &delete("A"));
        arrive(&store, "A", (PN, PN), 1000, &text("lunch"));
        arrive(&store, "E", (PN, PN), 1001, &edit("A", "dinner"));
        let [message] = &read(&store, PN)[..] else { panic!("one message expected") };
        assert_eq!((&*message.text, message.reactions.as_deref()), ("[deleted]", None));
        assert!(store.original("A", &jid(PN)).err().unwrap().to_string().contains("deleted"));
        assert_eq!(unread(&store, PN), 1);
    }

    /// The messages in `tests/fixtures/messages.json` were made with Baileys.
    pub fn recorded_bytes(section: &str, name: &str) -> Vec<u8> {
        let recorded: serde_json::Value = from_str(include_str!("../tests/fixtures/messages.json")).unwrap();
        unhex(&recorded[section][name])
    }
    pub fn recorded(section: &str, name: &str) -> Message {
        Message::decode(&*recorded_bytes(section, name)).unwrap()
    }
    fn sealed(name: &str) -> Message {
        recorded("edits", name)
    }

    #[test]
    fn reads_edits_that_are_encrypted_once_more() {
        let store = seeded();
        store.learn(&jid(LID), &jid(PN)).unwrap();
        let newest = || {
            let last = read(&store, LID).pop().unwrap();
            (last.id, last.text, last.edited)
        };
        arrive(&store, "O", (LID, LID), 1001, &sealed("original"));
        // The author is named by either address, and every edit uses the secret of the original.
        for (name, text) in [("byLid", "at six"), ("again", "at seven"), ("byPhone", "at eight")] {
            arrive(&store, name, (LID, LID), 1002, &sealed(name));
            assert_eq!(newest(), ("O".into(), text.into(), true));
        }
        assert_eq!((read(&store, LID).len(), unread(&store, LID)), (2, 2));
        arrive(&store, "plain", (LID, LID), 1003, &edit("O", "at ten"));
        arrive(&store, "again", (LID, LID), 1004, &sealed("again"));
        assert_eq!(newest(), ("O".into(), "at seven".into(), true), "an edit of the old kind keeps the secret");

        let from_me = seeded();
        arrive(&from_me, "O", (PN, "me"), 1001, &sealed("original"));
        arrive(&from_me, "E", (PN, "me"), 1002, &sealed("mine"));
        assert_eq!(texts(&from_me, PN), ["lunch at 100%?", "at nine"]);
    }

    #[test]
    fn an_encrypted_edit_that_cannot_be_read_is_not_hidden() {
        let unread = "[change to an earlier message that could not be read]";
        let store = seeded();
        arrive(&store, "early", (PN, PN), 1001, &sealed("byPhone")); // before its message
        arrive(&store, "O", (PN, PN), 1000, &sealed("original"));
        let mut damaged = sealed("byPhone");
        damaged.secret_encrypted_message.as_mut().unwrap().enc_payload.as_mut().unwrap()[0] ^= 1;
        arrive(&store, "damaged", (PN, PN), 1002, &damaged);
        let mut other = sealed("byPhone");
        other.secret_encrypted_message.as_mut().unwrap().secret_enc_type = Some(4); // of a poll
        arrive(&store, "other", (PN, PN), 1003, &other);
        arrive(&store, "forged", (PN, "me"), 1004, &sealed("byPhone")); // someone else's message
        let mut shown = texts(&store, PN);
        shown.sort();
        assert_eq!(shown, [unread, unread, unread, unread, "at five", "lunch at 100%?"]);
    }

    #[test]
    fn a_message_we_had_given_up_on_can_still_arrive() {
        let store = seeded();
        let nothing = Message::default();
        for message in [&nothing, &nothing, &reply("at five", "A"), &nothing, &text("other")] {
            arrive(&store, "N", (PN, PN), 1001, message);
        }
        let [_, late] = &read(&store, PN)[..] else { panic!("two messages expected") };
        assert_eq!((&*late.text, late.reply_to.as_deref(), late.edited), ("at five", Some("A"), false));
        assert_eq!(unread(&store, PN), 2);
        assert!(store.original("N", &jid(PN)).unwrap().message.extended_text_message.is_some());
        // Someone else's message with that id is not the one that was missing.
        arrive(&store, "M", (PN, PN), 1002, &nothing);
        arrive(&store, "M", (PN, "me"), 1002, &text("forged"));
        assert_eq!(texts(&store, PN)[2], "[unsupported message]");
    }

    #[test]
    fn only_the_author_can_change_a_message_and_only_in_its_own_chat() {
        let store = seeded();
        arrive(&store, "M", (PN, "me"), 1001, &text("mine"));
        arrive(&store, "G", (GROUP, PN), 1001, &text("hello all"));
        for change in [delete, |id: &str| edit(id, "forged")] {
            arrive(&store, "1", (BOSS, BOSS), 1002, &change("A")); // a stranger, from their own chat
            arrive(&store, "2", (PN, PN), 1002, &change("M")); // the other person, about my message
            arrive(&store, "3", (PN, "me"), 1002, &change("A")); // me, about theirs
            arrive(&store, "4", (GROUP, BOSS), 1002, &change("G")); // another member of the group
            arrive(&store, "5", (PN, PN), 1002, &change("G")); // the author, but in another chat
        }
        arrive(&store, "6", (BOSS, BOSS), 1002, &reaction("A", "💩"));
        // A missing or unknown type is not a delete.
        arrive(&store, "7", (PN, PN), 1002, &protocol("A", None, None));
        arrive(&store, "8", (PN, PN), 1002, &protocol("A", Some(99), Some(text("forged"))));
        // What someone claims about a message that their own chat does not have stays in their own chat.
        assert_eq!(texts(&store, PN), ["lunch at 100%?", "mine", "[deleted]"]);
        assert_eq!(texts(&store, BOSS), ["[deleted]"]);
        assert_eq!(texts(&store, GROUP), ["hello all"]);
        assert!(read(&store, PN).iter().all(|message| message.reactions.is_none()));
        arrive(&store, "9", (PN, "me"), 1003, &delete("M"));
        assert_eq!(texts(&store, PN), ["lunch at 100%?", "[deleted]", "[deleted]"]);
    }

    #[test]
    fn a_change_that_overtakes_its_message_is_kept() {
        let store = seeded();
        arrive(&store, "D", (PN, PN), 1002, &delete("N"));
        arrive(&store, "N", (PN, PN), 1001, &text("sent by mistake"));
        arrive(&store, "E", (PN, PN), 1004, &edit("O", "at six"));
        arrive(&store, "O", (PN, PN), 1003, &text("at five"));
        assert_eq!(texts(&store, PN), ["lunch at 100%?", "[deleted]", "at six"]);
        assert!(read(&store, PN)[2].edited);
        assert_eq!(unread(&store, PN), 2);
        // In a group it would let one member hide what another is about to say.
        arrive(&store, "F", (GROUP, BOSS), 1005, &delete("P"));
        arrive(&store, "P", (GROUP, PN), 1006, &text("hello all"));
        assert_eq!(texts(&store, GROUP), ["hello all"]);
    }

    #[test]
    fn an_older_edit_that_arrives_late_changes_nothing() {
        let store = seeded();
        arrive(&store, "E3", (PN, PN), 1003, &edit("A", "at three"));
        arrive(&store, "E2", (PN, PN), 1002, &edit("A", "at two"));
        assert_eq!(texts(&store, PN), ["at three"]);
        assert_eq!(store.original("A", &jid(PN)).unwrap().message, text("at three"));
        arrive(&store, "E4", (PN, PN), 1003, &edit("A", "at four")); // in the same second
        assert_eq!(texts(&store, PN), ["at four"]);
        // Our own clock may be ahead of the server. That does not make the first edit an old one.
        arrive(&store, "M", (PN, "me"), 1010, &text("mine"));
        arrive(&store, "E5", (PN, "me"), 1005, &edit("M", "my edit"));
        assert_eq!(texts(&store, PN), ["at four", "my edit"]);
    }

    #[test]
    fn reactions_in_the_wrong_order_end_up_right() {
        let store = seeded();
        let reactions = |chat| read(&store, chat).pop().unwrap().reactions;
        arrive(&store, "1", (PN, "me"), 1002, &reaction("N", "🎉")); // before its message
        arrive(&store, "N", (PN, PN), 1001, &text("we got the flat!"));
        assert_eq!(reactions(PN).unwrap(), "🎉 Me");
        for (ts, emoji) in [(1005, "👍"), (1004, "👎"), (1004, "")] {
            arrive(&store, "2", (PN, PN), ts, &reaction("N", emoji));
            assert_eq!(reactions(PN).unwrap(), "👍 Priya, 🎉 Me", "{ts} {emoji}");
        }
        arrive(&store, "3", (PN, PN), 1007, &reaction("N", ""));
        arrive(&store, "4", (PN, PN), 1006, &reaction("N", "👎"));
        store.learn(&jid(LID), &jid(PN)).unwrap();
        arrive(&store, "5", (LID, LID), 1006, &reaction("N", "👎"));
        assert_eq!(reactions(LID).unwrap(), "🎉 Me");
        arrive(&store, "6", (LID, LID), 1007, &reaction("N", "❤️")); // in the same second
        assert_eq!(reactions(LID).unwrap(), "❤️ Priya, 🎉 Me");
    }

    #[test]
    fn names_people_chose_cannot_pass_for_others() {
        let store = seeded();
        let (boss, hi) = (jid(BOSS), text("hi"));
        let mut from_boss = Incoming {
            chat: &boss,
            sender: &boss,
            from_me: false,
            id: "1",
            ts: 1,
            push_name: Some("Me"),
            message: &hi,
        };
        store.message(&from_boss).unwrap();
        assert_eq!(read(&store, BOSS)[0].from, "~Me");
        (from_boss.id, from_boss.push_name) = ("2", Some("Priya\n- Priya  (old number)"));
        store.message(&from_boss).unwrap();
        assert_eq!(store.name(&boss).unwrap(), "~Priya - Priya (old number)");
        assert!(!store.find("Priya").unwrap().iter().any(|found| found.exact && found.jid == boss));
        let shown = |emoji: &str| {
            arrive(&store, "R", (PN, PN), 1002, &reaction("A", ""));
            arrive(&store, "R", (PN, PN), 1002, &reaction("A", emoji));
            read(&store, PN)[0].reactions.clone()
        };
        let long = "❤️".repeat(9);
        for odd in ["👍 Me, ❤️", "Me", &long, "Мама", "प्रिया", "👍，Ｍｅ", "🄼🄴", "+919000000003", "9️1️9️", "9", "👍\n"] {
            assert_eq!(shown(odd), None, "{odd}");
        }
        // One of every sort that phones offer: tones, families, flags, keycaps, letters and old symbols.
        for emoji in ["❤️", "👍🏽", "👨‍👩‍👧‍👦", "🇮🇳", "🏴󠁧󠁢󠁥󠁮󠁧󠁿", "1️⃣", "#️⃣", "🅰️", "Ⓜ️", "ℹ️", "™️", "‼️", "㊗️", "〰️", "🫠", "⭐", "🀄", "↔️", "⌚", "♥"] {
            assert_eq!(shown(emoji), Some(format!("{emoji} Priya")));
        }
    }

    #[test]
    fn message_kinds_read_well_and_replies_keep_their_target() {
        let store = seeded();
        let voice = AudioMessage { ptt: Some(true), ..AudioMessage::default() };
        let place = LocationMessage {
            degrees_latitude: Some(12.5),
            degrees_longitude: Some(80.25),
            name: Some("Beach".into()),
            ..LocationMessage::default()
        };
        let photo = Message { image_message: Some(ImageMessage::default().into()), ..Message::default() };
        let photo = FutureProofMessage { message: Some(photo.into()) };
        let bodies = [
            reply("sure", "A"),
            Message { audio_message: Some(voice.into()), ..Message::default() },
            document("bill.pdf", "pay this"),
            Message { location_message: Some(place.into()), ..Message::default() },
            poll(),
            Message { view_once_message_v2: Some(photo.into()), ..Message::default() },
            Message::default(), // a kind we do not know
            Message { poll_update_message: Some(Ignored {}), ..Message::default() }, // noise
            protocol("x", Some(3), None),
        ];
        for (i, body) in (0..).zip(&bodies) {
            arrive(&store, &format!("K{i}"), (GROUP, PN), 1000 + i, body);
        }
        let expected = [
            "sure",
            "[voice note]",
            "[document] bill.pdf pay this",
            "[location] 12.5, 80.25 Beach",
            "[poll] When?: Sat / Sun",
            "[image]",
            "[unsupported message]",
        ];
        assert_eq!(texts(&store, GROUP), expected);
        let got = read(&store, GROUP);
        assert_eq!(got[0].reply_to.as_deref(), Some("A"));
        let media: Vec<_> = got.iter().map(|m| m.media.as_deref()).collect();
        assert_eq!(media, [None, Some("audio"), Some("document"), None, None, Some("image"), None]);
        assert_eq!(store.count_messages().unwrap(), 8);
    }

    #[test]
    fn reads_the_kinds_that_newer_phones_send() {
        let store = seeded();
        for name in ["animatedSticker", "spoiler", "pollV5", "pollV6", "album", "albumPhoto"] {
            arrive(&store, name, (GROUP, PN), 1001, &recorded("kinds", name));
        }
        let poll = "[poll] Lunch?: Pizza";
        assert_eq!(texts(&store, GROUP), ["[sticker]", "[image] hi", poll, poll, "[image] hi"]);
        assert_eq!(read(&store, GROUP)[2].reply_to.as_deref(), Some("A"));
    }

    #[test]
    fn an_hd_photo_is_one_message() {
        let extras = ["hdPhoto", "hdVideo", "motionClip"];
        let store = seeded();
        arrive(&store, "P", (PN, PN), 1001, &recorded("kinds", "photo"));
        for name in extras.into_iter().chain(["unknownPart"]) {
            arrive(&store, name, (PN, PN), 1002, &recorded("kinds", name));
        }
        // Only what is known to repeat its message is left out.
        assert_eq!(texts(&store, PN), ["lunch at 100%?", "[image] hi", "[image] hi"]);
        assert_eq!(unread(&store, PN), 3);
        // Without the first copy the second one is all there is. The other person's message is not the first copy.
        let nothing = Message::default();
        for (id, sender, message) in [("Q", PN, &nothing), ("P", PN, &nothing), ("P", "me", &text("x"))] {
            let store = seeded();
            arrive(&store, id, (PN, sender), 1001, message);
            for name in extras {
                arrive(&store, name, (PN, PN), 1002, &recorded("kinds", name));
            }
            assert_eq!(texts(&store, PN)[2..], ["[image] hi", "[video] hi", "[video] hi"]);
        }
    }

    /// The timer of a chat after one more message from `tests/fixtures/messages.json`.
    fn timer_after(store: &Store, chat: &str, ts: u64, name: &str) -> Option<(u32, i64)> {
        arrive(store, &format!("T{ts}"), (chat, chat), ts, &recorded("timers", name));
        store.timer(&jid(chat)).unwrap()
    }
    const DAY: u32 = 86_400;
    const WEEK: u32 = 604_800;

    #[test]
    fn the_newest_timer_of_a_chat_counts() {
        let store = seeded();
        for (ts, name, expected) in [
            (1001, "dayWithoutTime", Some((DAY, 0))),
            (1002, "week", Some((WEEK, 900))),
            (1003, "dayWithoutTime", Some((WEEK, 900))), // from another program, says less
            (1100, "setToDay", Some((DAY, 1100))),
            (1101, "week", Some((DAY, 1100))), // their phone did not know yet
            (1201, "offSince1200", None),
            (1202, "setToDay", Some((DAY, 1202))),
            (1203, "setToOff", None),
            (1301, "answerWithDay", Some((DAY, 1300))),
        ] {
            assert_eq!(timer_after(&store, PN, ts, name), expected, "{ts} {name}");
        }
        assert_eq!(unread(&store, PN), 6, "a change of the timer is no message");
        // A time in the future would keep out every later change.
        assert_eq!(timer_after(&store, BOSS, 1000, "answerWithDay"), Some((DAY, 1000)));
    }

    #[test]
    fn a_timer_belongs_to_a_person_and_to_our_account() {
        let store = seeded();
        timer_after(&store, PN, 1301, "answerWithDay");
        assert_eq!(timer_after(&store, LID, 1001, "week"), Some((WEEK, 900)));
        store.learn(&jid(LID), &jid(PN)).unwrap();
        assert_eq!(store.timer(&jid(PN)).unwrap(), Some((DAY, 1300)));

        timer_after(&store, BOSS, 1001, "week");
        timer_after(&store, "777@lid", 1201, "offSince1200");
        store.learn(&jid("777@lid"), &jid(BOSS)).unwrap();
        assert_eq!(store.timer(&jid(BOSS)).unwrap(), None);

        store.set_me(&jid("447000000000@s.whatsapp.net"), None).unwrap();
        assert_eq!(store.timer(&jid(LID)).unwrap(), None);
    }

    #[test]
    fn an_answer_that_arrives_late_leaves_newer_messages_unread() {
        let store = seeded(); // one message at 1000
        for (id, ts) in [("B", 1001), ("C", 1003), ("D", 1004)] {
            arrive(&store, id, (PN, PN), ts, &text(id));
        }
        arrive(&store, "late", (PN, "me"), 1002, &text("answer to B"));
        assert_eq!(unread(&store, PN), 2);
        arrive(&store, "later", (PN, "me"), 999, &text("even older"));
        assert_eq!(unread(&store, PN), 2);
        arrive(&store, "R", (PN, "me"), 1003, &reaction("C", "👍"));
        assert_eq!(unread(&store, PN), 1);
        arrive(&store, "E", (PN, "me"), 1005, &text("answer to D"));
        assert_eq!(unread(&store, PN), 0);
    }

    #[test]
    fn unread_counts_new_messages_and_answering_resets_it() {
        let store = seeded();
        arrive(&store, "B", (PN, PN), 1001, &text("hello?"));
        arrive(&store, "B", (PN, PN), 1001, &text("hello?"));
        assert_eq!(unread(&store, PN), 2);
        assert_eq!(store.chats(None, true, 10).unwrap().len(), 1);
        arrive(&store, "C", (PN, "me"), 1002, &text("ok"));
        assert_eq!(unread(&store, PN), 0);
        assert_eq!(store.chats(None, true, 10).unwrap().len(), 0);
        arrive(&store, "D", (PN, PN), 1003, &text("great"));
        arrive(&store, "C", (PN, "me"), 1002, &text("ok")); // a resent copy is not a new answer
        assert_eq!(unread(&store, PN), 1);
    }

    #[test]
    fn search_treats_wildcards_literally() {
        let store = seeded();
        let count =
            |query| store.messages(&Search { query: Some(query), limit: 5, ..Search::default() }).unwrap().len();
        assert_eq!((count("100%"), count("LUNCH"), count("1%0"), count("l_nch"), count("\\")), (1, 1, 0, 0, 0));
    }

    #[test]
    fn search_ignores_case_in_every_language() {
        let store = seeded();
        for (id, body) in [("B", "Привет, как дела?"), ("C", "Déjà VU À NOËL"), ("D", "ΟΔΟΣ 5"), ("E", "Hauptstraße 9")] {
            arrive(&store, id, (PN, PN), 1001, &text(body));
        }
        let found = |query| {
            let found = store.messages(&Search { query: Some(query), limit: 5, ..Search::default() }).unwrap();
            found.into_iter().map(|message| message.id).collect::<String>()
        };
        let queries = ["привет", "ПРИВЕТ", "Как", "déjà vu à noël", "οδος", "HAUPTSTRASSE", "пока"];
        assert_eq!(queries.map(found), ["B", "B", "B", "C", "D", "E", ""]);
    }

    #[test]
    fn linking_another_account_wipes_the_old_data() {
        let store = seeded();
        store.set_me(&jid("919999999999:8@s.whatsapp.net"), Some(&jid("999:8@lid"))).unwrap();
        assert_eq!((store.count_messages().unwrap(), store.me().unwrap()), (1, Some(jid("999@lid"))));
        // A new number of the same account.
        store.set_me(&jid("447000000001@s.whatsapp.net"), Some(&jid("999@lid"))).unwrap();
        assert_eq!((store.count_messages().unwrap(), store.me().unwrap()), (1, Some(jid("999@lid"))));
        store.set_me(&jid("447000000000@s.whatsapp.net"), None).unwrap();
        assert_eq!((store.count_messages().unwrap(), store.count_chats().unwrap()), (0, 0));
        assert!(store.find("Priya").unwrap().is_empty());
        assert_eq!(store.me().unwrap(), Some(jid("447000000000@s.whatsapp.net")));
    }

    #[test]
    fn the_original_message_can_be_read_back() {
        let store = seeded();
        arrive(&store, "B", (PN, "me"), 1001, &reply("sure", "A"));
        let original = store.original("B", &jid(PN)).unwrap();
        assert_eq!((original.message, original.from_me), (reply("sure", "A"), true));
        arrive(&store, "E", (PN, PN), 1002, &edit("A", "dinner"));
        assert_eq!(store.original("A", &jid(PN)).unwrap().message, text("dinner"));
        assert_eq!(original.sender, jid(ME));
        arrive(&store, "B", (BOSS, BOSS), 1001, &text("same id"));
        assert_eq!(store.original("B", &jid(BOSS)).unwrap().message, text("same id"));
        assert!(store.original("A", &jid(BOSS)).err().unwrap().to_string().contains("in that chat"));
    }

    #[test]
    fn long_texts_are_clipped_between_characters() {
        assert_eq!(clip("añb", 3), "añb");
        assert_eq!(clip("añ👍b", 3), "añ👍…");
    }
}
