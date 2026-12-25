//! Keeps one connection to WhatsApp alive: logs in, answers the server, encrypts and decrypts messages.
//! One task owns the connection and the keys. This file decides when to connect, `live.rs` handles what arrives,
//! `send.rs` what leaves.
mod live;
mod send;
#[cfg(test)]
mod tests;

use super::{
    jid::Jid,
    keys::{Device, Keys},
    message::Envelope,
    pairing,
    proto::Message,
    socket::{self, Socket, Wire},
};
use anyhow::{Context, Result, anyhow};
use chrono::Local;
use futures_util::{FutureExt, future::BoxFuture};
use live::Live;
use send::{DeviceLists, Recent, Tally};
use std::{
    fmt, fs,
    future::pending,
    io::ErrorKind,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    pin::pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    select,
    sync::{mpsc, oneshot, watch},
    task::AbortHandle,
    time::{sleep, timeout},
};

/// How long `stop` waits for a polite end.
const STOP_LIMIT: Duration = Duration::from_secs(3);
/// Between two attempts to connect, before jitter.
const LONGEST_PAUSE: Duration = Duration::from_secs(24);
const ON_THE_PHONE: &str = "open WhatsApp on the phone to see why";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Connection {
    #[default]
    Connecting,
    /// Logged in.
    Open,
    /// Waiting to reconnect, or given up. `State::detail` says why.
    Offline,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub connection: Connection,
    /// The text of the QR code to scan right now.
    pub qr: Option<String>,
    /// Everything that arrived while we were offline has been handled.
    pub caught_up: bool,
    pub detail: Option<String>,
}

/// `Link::send` failed after the message had left: `error.downcast_ref::<Unconfirmed>()`. It may arrive all the same.
#[derive(Debug)]
pub struct Unconfirmed {
    pub id: String,
    pub why: &'static str,
}

impl fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let advice = "It is unknown whether the message was delivered, even if it shows in the chat here. \
            Do not send it again unless the user has checked the chat on their phone";
        write!(f, "{}. {advice}", self.why)
    }
}

/// What the app needs from the connection. A trait so that tests can use a fake.
pub trait Link: Send + Sync {
    fn state(&self) -> State;
    /// Connects again if the client gave up, for example because no one scanned the QR codes in time.
    fn wake(&self);
    /// Sends to one person and returns the message id once the server has accepted it. Fails with `Unconfirmed` when
    /// the message left but the server never answered. After any other error, it was not sent.
    fn send(&self, to: Jid, message: Message) -> BoxFuture<'_, Result<String>>;
    /// The address of a phone number (digits only), or None when it is not on WhatsApp.
    fn find_number(&self, digits: String) -> BoxFuture<'_, Result<Option<Jid>>>;
    fn stop(&self) -> BoxFuture<'_, ()>;
}

/// Where arriving things go. Called one at a time from the connection's task, so these must be quick.
pub trait Inbox: Send + Sync {
    /// We are logged in as this account.
    fn linked(&self, me: &Jid, lid: Option<&Jid>) -> Result<()>;
    /// Two addresses belong to one person.
    fn same_person(&self, a: &Jid, b: &Jid) -> Result<()>;
    /// A decrypted message. On an error it is not acknowledged and its decryption is undone, so it will come again.
    fn message(&self, envelope: &Envelope, message: &Message) -> Result<()>;
    /// A message we sent earlier, for a device that asks for it again.
    fn sent_before(&self, chat: &Jid, id: &str) -> Option<Message>;
}

/// Starts connecting in the background. `keys` is the file that holds this device's keys and sessions.
pub fn start(keys: &Path, inbox: Arc<dyn Inbox>) -> Result<Arc<dyn Link>> {
    Ok(Arc::new(launch(keys, inbox, WhatsApp)?))
}

fn launch(path: &Path, inbox: Arc<dyn Inbox>, network: impl Network) -> Result<Handle> {
    let keys = Keys::open(path)?;
    let (commands, received) = mpsc::unbounded_channel();
    let (state, shown) = watch::channel(State::default());
    let client = Client {
        path: path.into(),
        device: keys.device()?,
        keys,
        inbox,
        commands: received,
        attempt: 0,
        live: Live::new(),
        devices: DeviceLists::default(),
        sent: Recent::default(),
        asked: Tally::default(),
        resent: Tally::default(),
        state,
    };
    Ok(Handle { commands, state: shown, task: tokio::spawn(client.run(network)).abort_handle() })
}

/// Where connections come from: WhatsApp, or a fake server in the tests.
trait Network: Send + Sync + 'static {
    type Wire: Wire;
    /// Introduces itself as a new device, or logs in when `device` is linked.
    fn connect(&self, device: Device) -> impl Future<Output = Result<Self::Wire>> + Send;
}

struct WhatsApp;

impl Network for WhatsApp {
    type Wire = Socket;
    async fn connect(&self, device: Device) -> Result<Self::Wire> {
        let payload = device.me.as_ref().map_or_else(|| pairing::registration(&device), pairing::login);
        socket::connect(&device.noise, &payload, device.routing.as_deref()).await
    }
}

type Reply<T> = oneshot::Sender<Result<T>>;

enum Command {
    Send(Jid, Box<Message>, Reply<String>),
    FindNumber(String, Reply<Option<Jid>>),
    Wake,
    Stop,
}

/// The app's end of the connection.
struct Handle {
    commands: mpsc::UnboundedSender<Command>,
    state: watch::Receiver<State>,
    task: AbortHandle,
}

impl Handle {
    async fn ask<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        // Should the task be gone, the reply is dropped along with the command, which ends the wait below.
        let _ = self.commands.send(command(reply));
        answer.await.context("the connection to WhatsApp was stopped")?
    }
}

impl Link for Handle {
    fn state(&self) -> State {
        // The task holds the other end. Once that is gone, by `stop` or a panic, the last state is no longer true.
        if self.state.has_changed().is_err() {
            return State { connection: Connection::Offline, detail: Some("stopped".into()), ..State::default() };
        }
        self.state.borrow().clone()
    }
    fn wake(&self) {
        let _ = self.commands.send(Command::Wake);
    }
    fn send(&self, to: Jid, message: Message) -> BoxFuture<'_, Result<String>> {
        self.ask(|reply| Command::Send(to, message.into(), reply)).boxed()
    }
    fn find_number(&self, digits: String) -> BoxFuture<'_, Result<Option<Jid>>> {
        self.ask(|reply| Command::FindNumber(digits, reply)).boxed()
    }
    fn stop(&self) -> BoxFuture<'_, ()> {
        let mut state = self.state.clone();
        async move {
            let _ = self.commands.send(Command::Stop);
            let _ = timeout(STOP_LIMIT, async { while state.changed().await.is_ok() {} }).await;
            self.task.abort();
        }
        .boxed()
    }
}

/// Why a connection ended, which decides what comes next.
#[derive(Debug, PartialEq)]
enum End {
    Stop,
    /// Connect again at once.
    Restart,
    /// The phone unlinked this device.
    LoggedOut,
    /// Trying again cannot help until someone asks for it.
    GiveUp(String),
    /// Trying again could make it worse until this much time has passed, no matter who asks.
    Banned(Duration),
    Lost(String),
}

/// In the handlers, an error means that our own files failed. What the server sent is then not answered, and the
/// connection ends, so that it comes again.
impl From<anyhow::Error> for End {
    fn from(error: anyhow::Error) -> Self {
        // Only SQLite's own text is sure to hold nothing private.
        let cause = error.chain().find_map(|cause| cause.downcast_ref::<rusqlite::Error>());
        let text = "could not save what arrived";
        Self::Lost(cause.map_or(text.into(), |cause| format!("{text}: {cause}")))
    }
}

struct Client {
    path: PathBuf,
    keys: Keys,
    /// The same as in `keys`.
    device: Device,
    inbox: Arc<dyn Inbox>,
    commands: mpsc::UnboundedReceiver<Command>,
    /// Connections since the last one that worked.
    attempt: u32,
    /// What belongs to the present connection only.
    live: Live,
    devices: DeviceLists,
    /// Messages we sent lately, for devices that ask again.
    sent: Recent,
    /// How often we asked for a message again.
    asked: Tally,
    /// How often a message was sent again.
    resent: Tally,
    /// Last, so that the file is closed by the time `stop` notices.
    state: watch::Sender<State>,
}

impl Client {
    async fn run(mut self, network: impl Network) {
        loop {
            let end = self.connection(&network).await;
            let can_wake = !matches!(end, End::Banned(_));
            let pause = match end {
                End::Stop => return,
                End::Restart if self.attempt == 0 => Some(Duration::ZERO),
                End::Restart => self.offline("WhatsApp asked for a new connection again", Some(pause(self.attempt))),
                End::LoggedOut => self.start_over(),
                End::GiveUp(detail) => self.offline(&detail, None),
                End::Banned(left) => {
                    let end = (Local::now() + left).format("%Y-%m-%d %H:%M");
                    let detail = format!("WhatsApp banned this account until {end} (402), {ON_THE_PHONE}");
                    self.offline(&detail, Some(left))
                }
                End::Lost(detail) => self.offline(&detail, Some(pause(self.attempt))),
            };
            self.attempt = self.attempt.saturating_add(1);
            let waited = match pause {
                Some(pause) if pause.is_zero() => continue,
                Some(pause) => self.meanwhile(sleep(pause), can_wake).await,
                None => self.meanwhile(pending(), true).await,
            };
            if waited == Err(End::Stop) {
                return;
            }
        }
    }

    /// Connects and stays connected for as long as possible.
    async fn connection(&mut self, network: &impl Network) -> End {
        self.state.send_modify(|state| state.connection = Connection::Connecting);
        let mut wire = match self.meanwhile(network.connect(self.device.clone()), false).await {
            Ok(Ok(wire)) => wire,
            Ok(Err(error)) => return End::Lost(format!("{error:#}")),
            Err(end) => return end,
        };
        self.live = Live::new();
        let talk = AssertUnwindSafe(self.talk(&mut wire)).catch_unwind().await;
        let end = talk.unwrap_or_else(|_| End::Lost("something went wrong inside the connection".into()));
        self.state.send_modify(|state| *state = State { detail: state.detail.take(), ..State::default() });
        self.drop_requests();
        if end == End::Stop {
            wire.close().await;
        }
        end
    }

    /// Waits for `work` while there is no connection. Fails with `Stop`, or with `Restart` when woken.
    async fn meanwhile<T>(&mut self, work: impl Future<Output = T>, can_wake: bool) -> Result<T, End> {
        let mut work = pin!(work);
        loop {
            let command = select! {
                done = &mut work => return Ok(done),
                command = self.commands.recv() => command,
            };
            match command {
                None | Some(Command::Stop) => return Err(End::Stop),
                Some(Command::Wake) if can_wake => return Err(End::Restart),
                Some(Command::Wake) => {}
                Some(command) => self.refuse(command),
            }
        }
    }

    /// Answers a command that needs a connection, when there is none.
    fn refuse(&self, command: Command) {
        let detail = self.state.borrow().detail.clone().unwrap_or_else(|| "still connecting".into());
        let error = anyhow!("not connected to WhatsApp ({detail})");
        match command {
            Command::Send(_, _, reply) => drop(reply.send(Err(error.context("the message was not sent")))),
            Command::FindNumber(_, reply) => drop(reply.send(Err(error))),
            Command::Wake | Command::Stop => {}
        }
    }

    /// Shows why there is no connection. `pause` is the time until the next attempt, or None to wait for `wake`.
    fn offline(&self, detail: &str, pause: Option<Duration>) -> Option<Duration> {
        note(&format!("disconnected: {detail}"));
        let state = State { connection: Connection::Offline, detail: Some(detail.into()), ..State::default() };
        self.state.send_replace(state);
        pause
    }

    /// Becomes a new device after the phone unlinked this one.
    fn start_over(&mut self) -> Option<Duration> {
        let unlinked = "this device was unlinked from the phone";
        match self.forget() {
            Ok(()) if self.attempt == 0 => self.offline(unlinked, Some(Duration::ZERO)),
            Ok(()) => self.offline(unlinked, Some(pause(self.attempt))),
            Err(error) => self.offline(&format!("{unlinked}, but its old keys could not be deleted: {error:#}"), None),
        }
    }

    fn forget(&mut self) -> Result<()> {
        for side in ["", "-wal", "-shm"] {
            let mut file = self.path.clone().into_os_string();
            file.push(side);
            fs::remove_file(file).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(e) })?;
        }
        // The old file closes after the new one opened. SQLite sees that it was deleted, and spares the new side files.
        self.keys = Keys::open(&self.path)?;
        self.device = self.keys.device()?;
        (self.devices, self.sent) = (DeviceLists::default(), Recent::default());
        Ok(())
    }
}

/// 1, 2, 4 ... seconds plus up to a quarter, so that not everyone comes back at the same moment. At most 30.
fn pause(attempt: u32) -> Duration {
    let pause = Duration::from_secs(1 << attempt.min(5)).min(LONGEST_PAUSE);
    pause.mul_f64(rand::random_range(1.0..1.25))
}

/// For the log. Never pass message content, addresses or keys.
fn note(text: &str) {
    eprintln!("whatsapp: {text}");
}
