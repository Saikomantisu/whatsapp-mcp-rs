//! Links the phone from a terminal.
use crate::daemon::reach;
use anyhow::{Context, Result};
use qrcode::{QrCode, render::unicode::Dense1x2};
use rmcp::{ServiceExt, model::CallToolRequestParams};
use serde::Deserialize;
use std::{fs, io::Write, path::Path, time::Duration};
use tokio::{process::Command, time::sleep};

#[derive(Deserialize)]
struct Status {
    state: String,
    account: Option<String>,
    detail: Option<String>,
}

/// Shows the QR code on `screen` until the phone has scanned it.
pub async fn login(dir: &Path, daemon: Command, screen: &mut impl Write) -> Result<()> {
    let client = ().serve(reach(dir, daemon).await?).await?;
    let mut shown = String::new();
    loop {
        let reply = client.call_tool(CallToolRequestParams::new("status")).await?;
        let text = reply.content.first().and_then(|content| content.as_text()).context("the daemon sent no status")?;
        let status: Status = serde_json::from_str(&text.text).with_context(|| text.text.clone())?;
        if status.state == "connected" {
            let account = status.account.as_deref().unwrap_or("your account");
            writeln!(screen, "\nLinked as {account}. New messages are stored from now on.")?;
            break;
        }
        let now = match fs::read_to_string(dir.join("qr.txt")) {
            Ok(qr) if status.state == "needs_login" => drawn(&qr)?,
            _ => format!("Not connected: {}\n", status.detail.as_deref().unwrap_or("waiting for a QR code")),
        };
        if now != shown {
            write!(screen, "\x1b[2J\x1b[H{now}")?; // clears the terminal first
            screen.flush()?;
            shown = now;
        }
        sleep(Duration::from_secs(1)).await;
    }
    client.cancel().await?;
    Ok(())
}

/// Black on white whatever the terminal's own colours are, or phones cannot scan it.
fn drawn(qr: &str) -> Result<String> {
    let picture = QrCode::new(qr)?.render::<Dense1x2>().build();
    let lines: Vec<_> = picture.lines().map(|line| format!("\x1b[30;107m{line}\x1b[0m\n")).collect();
    Ok(format!("{}Phone: WhatsApp > Settings > Linked devices > Link a device, then scan.\n", lines.concat()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        daemon::{IDLE, daemon},
        protocol::client::State,
        whatsapp::tests::{FakeLink, ONLINE},
    };
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn shows_each_new_qr_code_until_the_phone_is_linked() {
        let dir = tempfile::tempdir().unwrap();
        let waiting = |qr: &str| State { qr: Some(qr.into()), ..State::default() };
        let link = Arc::new(FakeLink { state: Mutex::new(waiting("2@first")), ..FakeLink::default() });
        let fake = link.clone();
        let running = async { daemon(dir.path(), IDLE, |_, _| Ok(fake)).await.unwrap() };
        let mut screen = Vec::new();
        let phone = async {
            for next in [waiting("2@second"), ONLINE] {
                sleep(Duration::from_millis(2500)).await;
                *link.state.lock().unwrap() = next;
            }
        };
        tokio::select! {
            () = running => panic!("the daemon ended"),
            (done, ()) = async { tokio::join!(login(dir.path(), Command::new("false"), &mut screen), phone) } => done.unwrap(),
        }
        let screen = String::from_utf8(screen).unwrap();
        let pages: Vec<_> = screen.split("\x1b[2J\x1b[H").skip(1).collect();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0], drawn("2@first").unwrap());
        assert!(pages[1].starts_with(&drawn("2@second").unwrap()));
        assert!(pages[1].contains("\nLinked as your account."));
    }
}
