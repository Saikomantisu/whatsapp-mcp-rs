//! Turns a WhatsApp message body into something readable.
use crate::protocol::proto::{ContextInfo, Message};

pub struct Described {
    pub kind: &'static str,
    pub text: String,
    pub reply_to: Option<String>,
}

/// The message itself, without the wrappers for disappearing, view-once, edited and similar messages.
pub fn content(message: &Message) -> &Message {
    let mut message = message;
    while let Some(inner) = [
        &message.ephemeral_message,
        &message.view_once_message,
        &message.document_with_caption_message,
        &message.view_once_message_v2,
        &message.view_once_message_v2_extension,
        &message.edited_message,
        &message.lottie_sticker_message,
        &message.associated_child_message,
        &message.spoiler_message,
    ]
    .into_iter()
    .flatten()
    .find_map(|wrapper| wrapper.message.as_deref())
    {
        message = inner;
    }
    message
}

/// None for protocol noise.
pub fn describe(message: &Message) -> Option<Described> {
    let content = content(message);
    let reply_to = context(message).and_then(|context| context.stanza_id);
    let (kind, text) = text(content).or_else(|| media(content)).or_else(|| other(content))?;
    Some(Described { kind, text, reply_to })
}

/// What a reply carries of the message it answers. Without what that message quoted itself, or replies would keep growing.
pub fn quotable(message: &Message) -> Message {
    let mut content = content(message).clone();
    take_context(&mut content);
    Message { message_context_info: None, sender_key_distribution_message: None, ..content }
}

/// What a message says about its chat and the message it answers.
pub fn context(message: &Message) -> Option<ContextInfo> {
    take_context(&mut content(message).clone())
}

fn take_context(content: &mut Message) -> Option<ContextInfo> {
    macro_rules! contexts {
        ($($body:ident)*) => {
            [$(content.$body.as_mut().and_then(|body| body.context_info.take()).map(|context| *context)),*]
        };
    }
    let found = contexts!(
        extended_text_message image_message video_message ptv_message audio_message document_message sticker_message
        contact_message contacts_array_message location_message live_location_message
        poll_creation_message poll_creation_message_v2 poll_creation_message_v3
            poll_creation_message_v5 poll_creation_message_v6
    );
    found.into_iter().flatten().next()
}

fn text(content: &Message) -> Option<(&'static str, String)> {
    let extended = || content.extended_text_message.as_ref().map(|body| body.text().to_owned());
    content.conversation.clone().or_else(extended).map(|text| ("text", text))
}

fn media(content: &Message) -> Option<(&'static str, String)> {
    let label = |kind: &'static str, name: Option<&String>, caption: Option<&String>| {
        let extra = [name, caption].into_iter().flatten().filter(|part| !part.is_empty());
        Some((kind, extra.fold(format!("[{kind}]"), |text, part| format!("{text} {part}"))))
    };
    if let Some(body) = &content.image_message {
        label("image", None, body.caption.as_ref())
    } else if let Some(body) = &content.video_message {
        label("video", None, body.caption.as_ref())
    } else if let Some(body) = &content.ptv_message {
        label("ptv", None, body.caption.as_ref())
    } else if let Some(body) = &content.document_message {
        label("document", body.file_name.as_ref(), body.caption.as_ref())
    } else if let Some(body) = &content.audio_message {
        Some(("audio", if body.ptt() { "[voice note]" } else { "[audio]" }.into()))
    } else if content.sticker_message.is_some() {
        label("sticker", None, None)
    } else {
        None
    }
}

fn other(content: &Message) -> Option<(&'static str, String)> {
    let poll = [
        &content.poll_creation_message,
        &content.poll_creation_message_v2,
        &content.poll_creation_message_v3,
        &content.poll_creation_message_v5,
        &content.poll_creation_message_v6,
    ];
    if let Some(body) = &content.contact_message {
        Some(("contact", format!("[contact] {}", body.display_name())))
    } else if content.contacts_array_message.is_some() {
        Some(("contactsArray", "[contactsArray]".into()))
    } else if let Some(body) = &content.location_message {
        let text = format!("[location] {}, {} {}", body.degrees_latitude(), body.degrees_longitude(), body.name());
        Some(("location", text.trim_end().into()))
    } else if let Some(body) = &content.live_location_message {
        Some(("liveLocation", format!("[location] {}, {}", body.degrees_latitude(), body.degrees_longitude())))
    } else if let Some(body) = poll.into_iter().flatten().next() {
        let options: Vec<_> = body.options.iter().map(|option| option.option_name()).collect();
        Some(("poll", format!("[poll] {}: {}", body.name(), options.join(" / "))))
    } else if content.secret_encrypted_message.is_some() {
        Some(("unsupported", "[change to an earlier message that could not be read]".into()))
    } else {
        // Reading skips the kinds we do not know, which leaves nothing. Say so, rather than hide that something came.
        let unknown = Message { message_context_info: None, ..content.clone() } == Message::default();
        unknown.then(|| ("unsupported", "[unsupported message]".into()))
    }
}
