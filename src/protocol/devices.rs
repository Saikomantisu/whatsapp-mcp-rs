//! Asking the server about people: which devices they have, and whether a number is on WhatsApp.
//! The requests have no `id` yet: whoever sends them adds one and matches the reply by it.
use super::{SERVER, jid::Jid, node::Node};
use anyhow::{Result, bail, ensure};

/// The device number that Meta's hosted business accounts always use.
const HOSTED_DEVICE: u16 = 99;

/// A person the server knows, with their other address and every linked device.
#[derive(Debug, PartialEq)]
pub struct Person {
    /// The address that was asked for.
    pub jid: Jid,
    pub lid: Option<Jid>,
    /// Full addresses of the same kind as `jid`, the phone (device 0) included. Empty when the server listed none.
    pub devices: Vec<Jid>,
}

/// Request: the devices (and LID) of these people. `sid` is any unique id.
/// Ask for ourselves too, by the same kind of address, to reach our own other devices.
pub fn devices_query(people: &[Jid], sid: &str) -> Node {
    let users = people.iter().map(|jid| Node::new("user").attr("jid", jid.bare())).collect();
    usync("message", sid, vec![Node::new("devices").attr("version", "2"), Node::new("lid")], users)
}

/// This device itself is in the list as well when we asked for ourselves: the caller must take it out.
/// People whose devices the server failed to look up are missing, so check that everyone asked for is there.
pub fn devices_reply(reply: &Node) -> Result<Vec<Person>> {
    Ok(users(reply)?.filter_map(person).collect())
}

fn person(user: &Node) -> Option<Person> {
    let jid = user.jid("jid")?.bare();
    let list = match user.child("devices") {
        Some(devices) if devices.child("error").is_some() => return None,
        devices => devices.and_then(|devices| devices.child("device-list")),
    };
    let mut devices = Vec::new();
    for entry in list.into_iter().flat_map(|list| list.all("device")) {
        let Some(device) = entry.get("id").and_then(|id| id.parse().ok()) else { continue };
        // The server refuses key requests for a linked device that has no key index.
        let usable =
            device == 0 || entry.get("key-index").is_some_and(|index| index.parse::<u32>().is_ok_and(|n| n > 0));
        let mut address = jid.with_device(device);
        if device == HOSTED_DEVICE || entry.get("is_hosted") == Some("true") {
            address.server = if jid.is_lid() { "hosted.lid" } else { "hosted" }.into();
        }
        if usable && !devices.contains(&address) {
            devices.push(address);
        }
    }
    let lid = user.child("lid").and_then(|lid| lid.jid("val")).map(|lid| lid.bare()).filter(Jid::is_lid);
    Some(Person { jid, lid, devices })
}

/// Request: is this phone number (digits only, with country code) on WhatsApp?
pub fn number_query(digits: &str, sid: &str) -> Node {
    let user = Node::new("user").nodes([Node::new("contact").text(&format!("+{digits}"))]);
    usync("interactive", sid, vec![Node::new("contact")], vec![user])
}

/// The number's address, or None when it is not on WhatsApp.
pub fn number_reply(reply: &Node) -> Result<Option<Jid>> {
    let mut users = users(reply)?;
    let Some(user) = users.next() else { return Ok(None) };
    ensure!(users.next().is_none(), "WhatsApp answered about more than one number");
    if let Some(error) = failure(user) {
        bail!("WhatsApp could not look up this number (error {error})");
    }
    match user.need_child("contact")?.need("type")? {
        "in" => Ok(Some(user.need("jid")?.parse::<Jid>()?.bare())),
        _ => Ok(None),
    }
}

/// Request: key bundles for these devices. The reply's `<list>` holds one `<user jid>` per device.
pub fn bundles_query(devices: &[Jid]) -> Node {
    let users: Vec<_> = devices.iter().map(|jid| Node::new("user").attr("jid", jid)).collect();
    request("encrypt", "get").nodes([Node::new("key").nodes(users)])
}

/// A request to the server, still without an id.
pub fn request(topic: &str, kind: &str) -> Node {
    Node::new("iq").attr("to", SERVER).attr("type", kind).attr("xmlns", topic)
}

fn usync(context: &str, sid: &str, wanted: Vec<Node>, users: Vec<Node>) -> Node {
    let body = [Node::new("query").nodes(wanted), Node::new("list").nodes(users)];
    let usync = Node::new("usync").attr("context", context).attr("mode", "query").attr("sid", sid);
    request("usync", "get").nodes([usync.attr("last", "true").attr("index", "0").nodes(body)])
}

/// The answers, one per person. An error that concerns everyone, such as too many requests, is in `<result>`.
fn users(reply: &Node) -> Result<impl Iterator<Item = &Node>> {
    ensure!(reply.get("type") == Some("result"), "WhatsApp refused to look someone up");
    let usync = reply.need_child("usync")?;
    if let Some(error) = usync.child("result").and_then(failure) {
        bail!("WhatsApp could not look anyone up (error {error})");
    }
    Ok(usync.need_child("list")?.all("user"))
}

/// The code of an `<error>` in any of the answers about one person.
fn failure(user: &Node) -> Option<&str> {
    user.children().iter().find_map(|answer| answer.child("error")).map(|error| error.get("code").unwrap_or("unknown"))
}

#[cfg(test)]
mod tests {
    use super::{
        super::{codec::tests::node, message::tests::sorted},
        *,
    };
    use serde_json::Value;

    fn devices() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/devices.json")).unwrap()
    }
    fn jids(json: &Value) -> Vec<Jid> {
        json.as_array().unwrap().iter().map(|jid| jid.as_str().unwrap().parse().unwrap()).collect()
    }
    fn reply(users: impl Into<Vec<Node>>) -> Node {
        let list = Node::new("list").nodes(users);
        Node::new("iq").attr("type", "result").nodes([Node::new("usync").nodes([list])])
    }
    fn error(code: &str) -> Node {
        Node::new("error").attr("code", code)
    }

    #[test]
    fn asks_like_baileys() {
        let devices = devices();
        assert_eq!(sorted(devices_query(&jids(&devices["people"]), "S1")), sorted(node(&devices["devicesQuery"])));
        assert_eq!(sorted(number_query("15550002222", "S1")), sorted(node(&devices["numberQuery"])));

        let query = bundles_query(&["1:2@lid".parse().unwrap(), "1@lid".parse().unwrap()]);
        assert_eq!(
            (query.get("xmlns"), query.get("type"), query.get("to")),
            (Some("encrypt"), Some("get"), Some(SERVER))
        );
        let asked: Vec<_> = query.child("key").unwrap().all("user").map(|user| user.get("jid").unwrap()).collect();
        assert_eq!(asked, ["1:2@lid", "1@lid"]);
    }

    #[test]
    fn reads_devices_like_baileys() {
        let devices = devices();
        let people = devices_reply(&node(&devices["reply"])).unwrap();
        let lids: Vec<_> = people.iter().map(|person| person.lid.as_ref().map(ToString::to_string)).collect();
        assert_eq!(serde_json::to_value(lids).unwrap(), devices["lids"]);
        assert_eq!(
            people.iter().flat_map(|person| person.devices.clone()).collect::<Vec<_>>(),
            jids(&devices["found"])
        );
        // Nobody disappears for having no device list.
        assert_eq!(people.len(), 4);
        assert!(people[2].devices.is_empty() && people[3].devices.is_empty());
    }

    #[test]
    fn reads_numbers_like_baileys() {
        for case in devices()["numbers"].as_array().unwrap() {
            let reply = node(&case["reply"]);
            assert_eq!(number_reply(&reply).unwrap().map(|jid| jid.to_string()).as_deref(), case["jid"].as_str());
        }
    }

    #[test]
    fn errors_are_not_answers() {
        let broken = Node::new("user").attr("jid", "1@lid").nodes([Node::new("devices").nodes([error("404")])]);
        // Failing to look up only the LID does not hide the person.
        let fine = Node::new("user").attr("jid", "2@lid").nodes([Node::new("lid").nodes([error("404")])]);
        let people =
            devices_reply(&reply([broken, fine, Node::new("user"), Node::new("user").attr("jid", "x")])).unwrap();
        assert_eq!(people, [Person { jid: "2@lid".parse().unwrap(), lid: None, devices: vec![] }]);

        let contact = |contact: Node| reply([Node::new("user").attr("jid", "1@s.whatsapp.net").nodes([contact])]);
        assert!(number_reply(&contact(Node::new("contact").nodes([error("429")]))).is_err());
        assert!(number_reply(&contact(Node::new("contact"))).is_err());
        let found = Node::new("user").attr("jid", "1@s.whatsapp.net").nodes([Node::new("contact").attr("type", "in")]);
        assert!(number_reply(&reply([found.clone(), found])).is_err());
        let result = Node::new("result").nodes([Node::new("devices").nodes([error("429")])]);
        let limited = Node::new("usync").nodes([result, Node::new("list")]);
        for bad in [
            Node::new("iq").attr("type", "error").nodes([error("400")]),
            Node::new("iq").attr("type", "result"),
            Node::new("iq").attr("type", "result").nodes([Node::new("usync")]),
            Node::new("iq").attr("type", "result").nodes([limited]),
        ] {
            assert!(devices_reply(&bad).is_err() && number_reply(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn skips_malformed_devices() {
        let device = |id: &str, index: &str| Node::new("device").attr("id", id).attr("key-index", index);
        let list = [
            device("0", "0"),
            device("0", ""),
            device("-1", "1"),
            device("70000", "1"),
            device("4", "x"),
            device("5", "1"),
        ];
        let list = Node::new("devices").nodes([Node::new("device-list").nodes(list)]);
        let people = devices_reply(&reply([Node::new("user").attr("jid", "1@lid").nodes([list])])).unwrap();
        assert_eq!(people[0].devices, ["1@lid".parse().unwrap(), "1:5@lid".parse().unwrap()]);
    }
}
