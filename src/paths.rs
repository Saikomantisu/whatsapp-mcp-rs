//! Where files live on disk.
use anyhow::{Context, Result};
use nix::sys::stat::{Mode, umask};
use std::{
    env,
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("WHATSAPP_MCP_DIR").filter(|dir| !dir.is_empty()) {
        return Ok(dir.into());
    }
    Ok(env::home_dir().context("no home directory, set WHATSAPP_MCP_DIR")?.join(".whatsapp-mcp"))
}

/// Creates the data directory, and keeps everything this process writes from now on private to this user.
pub fn prepare(dir: &Path) -> Result<()> {
    umask(Mode::from_bits_truncate(0o077));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))
}

pub fn socket(dir: &Path) -> PathBuf {
    dir.join("daemon2.sock") // version 1 has the same directory, and would answer on its own socket
}
pub fn log(dir: &Path) -> PathBuf {
    dir.join("daemon.log")
}
