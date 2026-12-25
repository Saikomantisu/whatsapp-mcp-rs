//! The one process that holds the WhatsApp session. Clients reach it through a private socket file.
use crate::{
    paths,
    protocol::client::{Inbox, Link},
    store::Store,
    tools::Server,
    whatsapp::WhatsApp,
};
use anyhow::{Context, Result, bail};
use rmcp::ServiceExt;
use rusqlite::{Connection, ErrorCode};
use std::{
    fs::{self, File},
    path::Path,
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    process::Command,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::sleep,
};

pub const IDLE: Duration = Duration::from_secs(5 * 60);

/// Two processes on one WhatsApp session log each other out. The system drops this lock if we crash.
fn take_lock(dir: &Path) -> Result<Option<Connection>> {
    let lock = Connection::open(dir.join("lock.db"))?;
    // The timeout matters: without it, two that start together can block each other and both give up.
    lock.busy_timeout(Duration::from_secs(8))?;
    match lock.execute_batch("BEGIN EXCLUSIVE") {
        Ok(()) => Ok(Some(lock)),
        Err(error) if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) => Ok(None),
        Err(error) => Err(error).context("cannot lock the data directory"),
    }
}

/// Serves until nobody has been connected for `idle`, or until the system asks it to stop.
/// Does nothing when another daemon already runs. `connect` is `client::start`, or a fake in tests.
pub async fn daemon(
    dir: &Path,
    idle: Duration,
    connect: impl FnOnce(&Path, Arc<dyn Inbox>) -> Result<Arc<dyn Link>>,
) -> Result<()> {
    let Some(_lock) = take_lock(dir)? else { return Ok(()) };
    File::create(paths::log(dir))?; // empties it
    let wa = WhatsApp::start(dir, Store::open(&dir.join("messages.db"))?, connect)?;
    let socket = paths::socket(dir);
    let _ = fs::remove_file(&socket); // left behind by a crash
    let served = serve(&socket, &wa, idle).await;
    let _ = fs::remove_file(&socket);
    wa.stop().await;
    served
}

async fn serve(socket: &Path, wa: &Arc<WhatsApp>, idle: Duration) -> Result<()> {
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    let listener = UnixListener::bind(socket).with_context(|| format!("cannot open {}", socket.display()))?;
    let mut clients = JoinSet::new();
    // WhatsApp queues messages for linked devices, so nothing is lost while this is not running.
    loop {
        tokio::select! {
            biased; // a client that is waiting counts more than the end of the idle time
            client = listener.accept() => match client {
                Ok((stream, _)) => { clients.spawn(talk(stream, wa.clone())); }
                Err(error) => {
                    eprintln!("cannot accept a client: {error}");
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = clients.join_next() => {}
            () = sleep(idle), if clients.is_empty() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
        }
    }
}

async fn talk(stream: UnixStream, wa: Arc<WhatsApp>) {
    // The error itself may quote what the client sent, so it stays out of the log.
    match Server(wa).serve(stream).await {
        Ok(server) => drop(server.waiting().await),
        Err(_) => eprintln!("a client left before the MCP handshake was done"),
    }
}

/// Connects to the daemon, starting it with `command` first if needed.
pub async fn reach(dir: &Path, mut command: Command) -> Result<UnixStream> {
    let socket = paths::socket(dir);
    if let Ok(stream) = UnixStream::connect(&socket).await {
        return Ok(stream);
    }
    let path = paths::log(dir);
    let log = File::options().append(true).create(true).open(&path)?;
    // Its own process group, so that Ctrl-C in this terminal does not reach it.
    command.stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log).process_group(0);
    let _daemon = command.spawn().context("cannot start the WhatsApp daemon")?;
    for _ in 0..100 {
        sleep(Duration::from_millis(100)).await;
        if let Ok(stream) = UnixStream::connect(&socket).await {
            return Ok(stream);
        }
    }
    bail!("WhatsApp daemon did not start, see {}", path.display())
}

/// Passes bytes between an MCP client and the daemon until the daemon closes the connection.
pub async fn proxy(
    dir: &Path,
    command: Command,
    mut input: impl AsyncRead + Unpin + Send + 'static,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let (mut from_daemon, mut to_daemon) = reach(dir, command).await?.into_split();
    tokio::spawn(async move {
        let _ = io::copy(&mut input, &mut to_daemon).await;
        let _ = to_daemon.shutdown().await; // the client is done, and the daemon answers by closing its side
    });
    io::copy(&mut from_daemon, &mut output).await?;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        store::tests::jid,
        whatsapp::tests::{FakeLink, ONLINE},
    };
    use rmcp::{RoleClient, model::CallToolRequestParams, service::RunningService};
    use std::{env, os::unix::fs::PermissionsExt, path::PathBuf, sync::Mutex};
    use tokio::{process::Child, time::timeout};

    /// Not a test by itself. The others run it as a process of its own: a daemon with a fake connection.
    #[tokio::test]
    async fn fake_daemon() {
        let Some(dir) = env::var_os("FAKE_DAEMON_DIR").map(PathBuf::from) else { return };
        let idle = Duration::from_millis(env::var("FAKE_DAEMON_IDLE_MS").unwrap().parse().unwrap());
        paths::prepare(&dir).unwrap();
        let connect = |_: &Path, inbox: Arc<dyn Inbox>| -> Result<Arc<dyn Link>> {
            inbox.linked(&jid("919999999999:3@s.whatsapp.net"), None)?;
            Ok(Arc::new(FakeLink { state: Mutex::new(ONLINE), ..FakeLink::default() }))
        };
        daemon(&dir, idle, connect).await.unwrap();
    }
    pub fn fake(dir: &Path, idle_ms: u32) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command.args(["--exact", "daemon::tests::fake_daemon", "--nocapture"]);
        command.env("FAKE_DAEMON_DIR", dir).env("FAKE_DAEMON_IDLE_MS", idle_ms.to_string());
        command
    }
    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    async fn soon(what: &str, done: impl Fn() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("waited too long for {what}");
    }

    type Client = RunningService<RoleClient, ()>;
    async fn call(client: &Client, name: &'static str, args: serde_json::Value) -> String {
        let request = CallToolRequestParams::new(name).with_arguments(serde_json::from_value(args).unwrap());
        let reply = client.call_tool(request).await.unwrap();
        reply.content[0].as_text().unwrap().text.clone()
    }

    /// The computer is busy, so that the daemon sees a waiting client and the end of the idle time at the same moment.
    #[tokio::test]
    async fn a_client_that_comes_just_as_the_idle_time_ends_is_served() {
        for _ in 0..12 {
            let home = tempfile::tempdir().unwrap();
            let dir = home.path().to_owned();
            let link = Arc::new(FakeLink { state: Mutex::new(ONLINE), ..FakeLink::default() });
            let running = tokio::spawn({
                let dir = dir.clone();
                async move { daemon(&dir, Duration::from_millis(30), |_, _| Ok(link)).await }
            });
            let connect = || std::os::unix::net::UnixStream::connect(paths::socket(&dir));
            soon("the socket", || connect().is_ok()).await;
            sleep(Duration::from_millis(10)).await;
            std::thread::sleep(Duration::from_millis(40)); // the daemon runs on this thread too
            let stream = connect().unwrap();
            stream.set_nonblocking(true).unwrap();
            let client = ().serve(UnixStream::from_std(stream).unwrap()).await.expect("the client was dropped");
            client.cancel().await.unwrap();
            running.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn two_daemons_started_together_leave_exactly_one() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("data");
        let start = || fake(&dir, 60_000).stdout(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        let (mut one, mut two) = (start(), start());
        // The file is there a moment before anyone listens.
        soon("the socket", || std::os::unix::net::UnixStream::connect(paths::socket(&dir)).is_ok()).await;
        let client = ().serve(UnixStream::connect(paths::socket(&dir)).await.unwrap()).await.unwrap();
        assert_eq!(mode(&dir), 0o700);
        for name in ["daemon2.sock", "daemon.log", "lock.db", "messages.db"] {
            assert_eq!(mode(&dir.join(name)) & 0o077, 0, "{name} is not private");
        }
        fs::write(paths::log(&dir), "written by the first").unwrap();

        // The second one gives up when it cannot get the lock, and leaves everything of the first alone.
        let mut left: Child = tokio::select! {
            _ = one.wait() => two,
            _ = two.wait() => one,
        };
        assert!(left.try_wait().unwrap().is_none());
        assert_eq!(fs::read_to_string(paths::log(&dir)).unwrap(), "written by the first");
        assert!(call(&client, "status", serde_json::json!({})).await.contains("\"connected\""));

        let pid = left.id().unwrap().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().await.unwrap().success());
        assert!(timeout(Duration::from_secs(5), left.wait()).await.unwrap().unwrap().success());
        assert!(!paths::socket(&dir).exists());
    }

    /// A client whose stdio process runs inside this test.
    async fn through_proxy(dir: &Path) -> Client {
        let (ours, theirs) = io::duplex(1 << 16);
        let (input, output) = io::split(theirs);
        let (dir, command) = (dir.to_owned(), fake(dir, 300));
        tokio::spawn(async move { proxy(&dir, command, input, output).await.unwrap() });
        ().serve(ours).await.unwrap()
    }

    #[tokio::test]
    async fn clients_talk_through_the_proxy_to_one_daemon_that_ends_when_idle() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("data");
        paths::prepare(&dir).unwrap();
        // Both find no daemon, and both start one.
        let (one, two) = tokio::join!(through_proxy(&dir), through_proxy(&dir));
        assert_eq!(one.list_all_tools().await.unwrap().len(), 6);
        let sent = call(&one, "send_message", serde_json::json!({"to": "+91 9000000009", "text": "hello"})).await;
        assert!(sent.contains("\"sent_to\": \"+919000000009\""), "{sent}");
        let seen = call(&two, "read_messages", serde_json::json!({"chat": "+919000000009"})).await;
        assert!(seen.contains("\"text\": \"hello\""), "{seen}");
        one.cancel().await.unwrap();
        sleep(Duration::from_millis(600)).await;
        let status = call(&two, "status", serde_json::json!({})).await;
        assert!(status.contains("\"connected\""), "must stay while a client is connected");
        two.cancel().await.unwrap();
        soon("the idle daemon to end", || !paths::socket(&dir).exists()).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_daemon_that_does_not_start_is_reported() {
        let home = tempfile::tempdir().unwrap();
        let error = reach(home.path(), Command::new("false")).await.err().unwrap().to_string();
        assert!(error.contains("did not start, see") && error.contains("daemon.log"), "{error}");
    }
}
