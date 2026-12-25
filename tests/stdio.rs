//! The real program as a client runs it. A stand-in for the daemon listens first, so the real daemon is never started.
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixListener,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Duration,
};

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_whatsapp-mcp"))
}
fn line(from: impl Read) -> String {
    let mut line = String::new();
    BufReader::new(from).read_line(&mut line).unwrap();
    line
}
fn ends(child: &mut Child) -> bool {
    (0..50).any(|_| {
        sleep(Duration::from_millis(100));
        child.try_wait().unwrap().is_some_and(|status| status.success())
    })
}

#[test]
fn passes_bytes_both_ways_and_ends_with_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = UnixListener::bind(dir.path().join("daemon2.sock")).unwrap();
    let start = || {
        let mut command = program();
        command.env("WHATSAPP_MCP_DIR", dir.path()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap()
    };
    let mut child = start();
    let (mut socket, _) = daemon.accept().unwrap();
    child.stdin.as_ref().unwrap().write_all(b"ping\n").unwrap();
    assert_eq!(line(&socket), "ping\n");
    socket.write_all(b"pong\n").unwrap();
    assert_eq!(line(child.stdout.as_mut().unwrap()), "pong\n");
    drop(socket);
    assert!(ends(&mut child), "must end with the daemon, although stdin is still open");

    let mut child = start();
    let (mut socket, _) = daemon.accept().unwrap();
    drop(child.stdin.take());
    assert_eq!(socket.read(&mut [0; 8]).unwrap(), 0, "the daemon must see that the client left");
    // What was still on its way is delivered.
    socket.write_all(b"late\n").unwrap();
    drop(socket);
    assert_eq!(line(child.stdout.as_mut().unwrap()), "late\n");
    assert!(ends(&mut child));
}

#[test]
fn anything_else_gets_a_one_line_usage() {
    for args in [&["--help"][..], &["login", "now"], &[""]] {
        let output = program().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!((&*output.stdout, &*output.stderr), (&b""[..], &b"usage: whatsapp-mcp [login]\n"[..]));
    }
}
