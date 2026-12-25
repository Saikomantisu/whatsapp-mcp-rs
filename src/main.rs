//! whatsapp-mcp         MCP server over stdio (what Claude runs)
//! whatsapp-mcp login   link your phone from a terminal
//! whatsapp-mcp daemon  started automatically, see daemon.rs
mod daemon;
mod describe;
mod login;
mod paths;
mod protocol;
mod store;
mod tools;
mod whatsapp;

use anyhow::Result;
use std::{env, io, process};
use tokio::process::Command;

async fn run(command: Option<&str>) -> Result<()> {
    let dir = paths::data_dir()?;
    paths::prepare(&dir)?;
    let mut daemon = Command::new(env::current_exe()?);
    daemon.arg("daemon");
    match command {
        Some("daemon") => daemon::daemon(&dir, daemon::IDLE, protocol::client::start).await,
        Some("login") => login::login(&dir, daemon, &mut io::stdout()).await,
        _ => daemon::proxy(&dir, daemon, tokio::io::stdin(), tokio::io::stdout()).await,
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str);
    if args.len() > 1 || !matches!(command, None | Some("daemon" | "login")) {
        eprintln!("usage: whatsapp-mcp [login]");
        process::exit(2);
    }
    let done = run(command).await;
    if let Err(error) = &done {
        eprintln!("{error:#}");
    }
    // Not a plain return: that would wait for a last line on stdin.
    process::exit(i32::from(done.is_err()));
}
