# whatsapp-mcp

An MCP server that lets Claude, or any other MCP client, read and send messages from your personal WhatsApp. It runs on your computer and connects to WhatsApp as a linked device, like WhatsApp Web does.

It is written in Rust. The WhatsApp Web protocol is implemented in this repository. Only the encryption comes from existing libraries, mainly Signal's `libsignal`.

> **WhatsApp can ban your account for using an unofficial client.** This one is new, so the risk is higher than with an established library. Link a spare number first.

**Status: 0.1.0.** The program gets real QR codes from WhatsApp, and the automated tests pass. Nobody has finished linking a phone or exchanged a real message with it yet.

## Set up

You need macOS or Linux, Rust 1.89 or newer, and `protoc`. It has only been run on macOS so far.

1. Install `protoc` and build the program.

   ```sh
   brew install protobuf
   cargo build --release
   ```

2. Link your phone. The command draws a QR code in the terminal. On the phone, open WhatsApp > Settings > Linked devices > Link a device, and scan it.

   ```sh
   ./target/release/whatsapp-mcp login
   ```

3. Add the server to Claude Code. Run this in the project folder.

   ```sh
   claude mcp add whatsapp --scope user -- "$PWD/target/release/whatsapp-mcp"
   ```

Other MCP clients take the same program as a stdio server:

```json
{
  "mcpServers": {
    "whatsapp": { "command": "/full/path/to/whatsapp-mcp-rs/target/release/whatsapp-mcp" }
  }
}
```

Then ask for something, for example:

- "Which WhatsApp chats have unread messages?"
- "What did +91 90000 00001 write today?"
- "Reply to the last one that I'll be there at 6."

## Tools

| Tool | What it does |
| --- | --- |
| `status` | Says whether WhatsApp is connected. Returns the QR code if no phone is linked. |
| `list_chats` | Lists recent chats with unread counts and the last message. |
| `find_contact` | Finds people by name or phone number. |
| `read_messages` | Reads one chat, up to 500 messages at a time. It does not send read receipts. |
| `search_messages` | Finds text in one chat or in all of them. |
| `send_message` | Sends a text message to one person, optionally as a reply. |

## How it picks the recipient

`send_message` refuses to guess. It sends only to one of these:

- A phone number with `+` and the country code. This also works for people you have never written to.
- A phone number without `+`, if it is the full number of someone you already have a chat with.
- A jid, which is WhatsApp's internal address. `find_contact` returns it.
- `Me`, for your own chat, or the exact name of a contact that version 1 of this program saved in the same folder.

A name that starts with `~` was chosen by that person and does not prove who they are. If you ask Claude to write to such a name, the tool returns the matching people, and Claude has to ask you which one you mean.

## What is missing

- **Groups.** Group messages are not stored, and you cannot send to a group.
- **Media.** A photo or file shows up as a label such as `[image]`. You cannot open or send one.
- **Messages that only the phone gets.** A view-once photo, for example, shows up as `[unsupported message]`. Open it on the phone.
- **Disappearing messages.** What Claude sends disappears from the phones like the rest of the chat, but this program keeps its own copy of every message.
- **Old messages.** Only messages that arrive after you link are stored.
- **Your saved names.** The names in your phone's contacts are not synced, so people appear under their `~` name.
- **Read status from the phone.** A chat stays unread here until you answer it, even if you read it on the phone.
- **Security code changes.** WhatsApp can warn you when a contact's encryption key changes. This program accepts the new key without telling you.

## Privacy and safety

- Your messages and login keys are stored unencrypted in `~/.whatsapp-mcp`. Only your user account can read them. Anyone who copies `keys.db` can use your WhatsApp.
- Messages that Claude reads are sent to Anthropic, or to whichever company runs your MCP client's model.
- Keep approval turned on for `send_message`. Someone can send you a message that tries to trick the model into writing to other people.

## When something goes wrong

Read `~/.whatsapp-mcp/daemon.log` first. It is emptied each time the background process starts.

| Message | What to do |
| --- | --- |
| `WhatsApp is not linked yet` | Run `whatsapp-mcp login` and scan the QR code. |
| `WhatsApp banned this account until ... (402)` | Open WhatsApp on the phone. It says why. The program logs in again when the ban ends. |
| `WhatsApp banned this account (406)` | Open WhatsApp on the phone. It says why. |
| `WhatsApp refuses this account (403)` | Open WhatsApp on the phone. It says why. |
| `WhatsApp no longer accepts this version (405)` | Raise `WEB_VERSION` in `src/protocol/mod.rs` to the current WhatsApp Web version and build again. |
| `another program took over this linked device (440)` | Stop any other program that uses a copy of `~/.whatsapp-mcp`. |
| `WhatsApp daemon did not start`, and the log says `path must be shorter than SUN_LEN` | Set `WHATSAPP_MCP_DIR` to a shorter path. macOS allows 90 characters. |

To unlink, remove the device on the phone under Linked devices. Then stop the background process and delete the stored messages and keys:

```sh
pkill -f "whatsapp-mcp daemon"
rm -r ~/.whatsapp-mcp
```

## How it works

Your MCP client starts `whatsapp-mcp`, which passes everything on to one background process over a private socket file. That process holds the connection to WhatsApp, so several clients can share one linked device. It starts when a client needs it and quits 5 minutes after the last client closes. WhatsApp keeps new messages for linked devices, and the process fetches them the next time it starts.

Set `WHATSAPP_MCP_DIR` to store the data somewhere other than `~/.whatsapp-mcp`.

## Changing the code

| Path in `src/` | What it holds |
| --- | --- |
| `main.rs`, `daemon.rs`, `login.rs`, `paths.rs` | The command, the background process, the QR code screen, and where files live |
| `tools.rs` | The MCP tools |
| `whatsapp.rs` | The recipient check and sending |
| `store.rs`, `describe.rs` | The message database, and messages as text |
| `protocol/client/` | Logging in, receiving, sending and reconnecting |
| `protocol/noise.rs`, `socket.rs`, `codec.rs`, `node.rs` | The encrypted connection to WhatsApp and its binary format |
| `protocol/pairing.rs`, `keys.rs`, `session.rs` | Linking, stored keys, and Signal encryption |
| `protocol/message.rs`, `devices.rs`, `jid.rs` | Messages and receipts, a person's devices, and addresses |

Check every change with both of these:

```sh
cargo test
cargo clippy --all-targets
```

Three tests are skipped by default. Run them after a change to `src/protocol/`:

```sh
# Asks the real WhatsApp for a QR code. Needs the internet, but no phone.
cargo test live -- --include-ignored

# Checks the encryption against version 7 of the npm package `libsignal`. Needs Node.
LIBSIGNAL_JS=/path/to/node_modules cargo test javascript -- --include-ignored
```

An old background process keeps running after you build. Stop it with `pkill -f "whatsapp-mcp daemon"` to use the new program.

## License

[AGPL-3.0](LICENSE), because `libsignal` uses it. This project is not connected to WhatsApp or Meta.
