//! Linking this device to a phone, and logging in afterwards.
use super::{
    SERVER, WEB_VERSION,
    jid::Jid,
    keys::{Device, rng},
    node::Node,
    noise::{raw, signed_by},
    proto::{
        AdvDeviceIdentity, AdvEncryptionType, AdvSignedDeviceIdentity, AdvSignedDeviceIdentityHmac, ClientPayload,
        DeviceProps,
        client_payload::{
            ConnectReason, ConnectType, DevicePairingRegistrationData, UserAgent, WebInfo,
            user_agent::{self, Platform, ReleaseChannel},
            web_info::WebSubPlatform,
        },
        device_props::{self, HistorySyncConfig, PlatformType},
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use prost::Message;
use sha2::Sha256;

// What a signature is about, so that one kind cannot be used as another.
const ACCOUNT: [u8; 2] = [6, 0];
const HOSTED_ACCOUNT: [u8; 2] = [6, 5];
const DEVICE: [u8; 2] = [6, 1];

/// `ClientPayload` for a device that is not linked yet. The server answers with QR codes.
pub fn registration(device: &Device) -> Vec<u8> {
    let version = WEB_VERSION.map(|part| part.to_string()).join(".");
    let pairing = DevicePairingRegistrationData {
        e_regid: Some(device.registration_id.to_be_bytes().into()),
        e_keytype: Some(vec![5]),
        e_ident: Some(raw(&device.identity.public_key).into()),
        e_skey_id: Some(device.signed_prekey_id.to_be_bytes()[1..].into()),
        e_skey_val: Some(raw(&device.signed_prekey.public_key).into()),
        e_skey_sig: Some(device.signed_prekey_signature.clone()),
        build_hash: Some(Md5::digest(version).to_vec()),
        device_props: Some(device_props().encode_to_vec()),
    };
    let payload =
        ClientPayload { passive: Some(false), pull: Some(false), device_pairing_data: Some(pairing), ..web_client() };
    payload.encode_to_vec()
}

/// `ClientPayload` for a linked device.
pub fn login(me: &Jid) -> Vec<u8> {
    let payload = ClientPayload {
        username: me.user.parse().ok(),
        device: Some(me.device.into()),
        passive: Some(true),
        pull: Some(true),
        lid_db_migrated: Some(false),
        ..web_client()
    };
    payload.encode_to_vec()
}

fn web_client() -> ClientPayload {
    let [primary, secondary, tertiary] = WEB_VERSION.map(Some);
    let user_agent = UserAgent {
        // WhatsApp refuses a web client that names macOS here.
        platform: Some(Platform::Web.into()),
        app_version: Some(user_agent::AppVersion { primary, secondary, tertiary }),
        mcc: Some("000".into()),
        mnc: Some("000".into()),
        os_version: Some("0.1".into()),
        device: Some("Desktop".into()),
        os_build_number: Some("0.1".into()),
        release_channel: Some(ReleaseChannel::Release.into()),
        locale_language_iso6391: Some("en".into()),
        locale_country_iso31661_alpha2: Some("US".into()),
    };
    ClientPayload {
        user_agent: Some(user_agent),
        web_info: Some(WebInfo { web_sub_platform: Some(WebSubPlatform::WebBrowser.into()) }),
        connect_type: Some(ConnectType::WifiUnknown.into()),
        connect_reason: Some(ConnectReason::UserActivated.into()),
        ..Default::default()
    }
}

/// How the phone lists us under "Linked devices", and which history we can take.
fn device_props() -> DeviceProps {
    let history = HistorySyncConfig {
        storage_quota_mb: Some(10240),
        inline_initial_payload_in_e2_ee_msg: Some(true),
        support_call_log_history: Some(false),
        support_bot_user_agent_chat_history: Some(true),
        support_cag_reactions_and_polls: Some(true),
        support_biz_hosted_msg: Some(true),
        support_recent_sync_chunk_message_count_tuning: Some(true),
        support_hosted_group_msg: Some(true),
        support_fbid_bot_chat_history: Some(true),
        support_message_association: Some(true),
        support_group_history: Some(true),
    };
    DeviceProps {
        os: Some("Mac OS".into()),
        version: Some(device_props::AppVersion { primary: Some(10), secondary: Some(15), tertiary: Some(7) }),
        platform_type: Some(PlatformType::Chrome.into()),
        require_full_sync: Some(false),
        history_sync_config: Some(history),
    }
}

/// The text to put in a QR code for one `<ref>` from `pair-device`.
pub fn qr_text(reference: &[u8], device: &Device) -> String {
    let reference = String::from_utf8_lossy(reference);
    let [noise, identity, secret] =
        [raw(&device.noise.public_key), raw(&device.identity.public_key), &device.adv_secret]
            .map(|key| BASE64_STANDARD.encode(key));
    // The last field is the kind of client: 1 is Chrome.
    format!("https://wa.me/settings/linked_devices#{reference},{noise},{identity},{secret},1")
}

/// Checks a `pair-success` against our keys, fills in `me`, `lid` and `account`, and returns the signed reply.
/// `success` is the whole `<iq>` around it. An error leaves the device as it was.
/// The caller saves the device before sending the reply. The server then restarts the connection (stream error 515).
pub fn finish(success: &Node, device: &mut Device) -> Result<Node> {
    let id = success.need("id")?;
    let pair = success.need_child("pair-success")?;
    let addresses = pair.need_child("device")?;
    let me: Jid = addresses.need("jid")?.parse()?;
    let hosted = Some(i32::from(AdvEncryptionType::Hosted));

    // Only the phone that scanned the QR code knows the secret in it.
    let sealed = AdvSignedDeviceIdentityHmac::decode(pair.need_child("device-identity")?.data())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&device.adv_secret)?;
    if sealed.account_type == hosted {
        mac.update(&HOSTED_ACCOUNT);
    }
    mac.update(sealed.details());
    mac.verify_slice(sealed.hmac()).map_err(|_| anyhow!("the pairing was not confirmed by the phone with our code"))?;

    let mut account = AdvSignedDeviceIdentity::decode(sealed.details())?;
    let identity = AdvDeviceIdentity::decode(account.details())?;
    let kind = if identity.device_type == hosted { HOSTED_ACCOUNT } else { ACCOUNT };
    let ours = raw(&device.identity.public_key);
    let signed = [&kind, account.details(), ours].concat();
    let valid = signed_by(account.account_signature_key(), &signed, account.account_signature());
    ensure!(valid, "the account's signature on this device is wrong");

    let signed = [&DEVICE, account.details(), ours, account.account_signature_key()].concat();
    let signature = device.identity.calculate_signature(&signed, &mut rng());
    account.device_signature = Some(signature.context("could not sign the pairing")?.into());
    let stored = account.encode_to_vec();
    // The server knows the account key and does not want it back.
    account.account_signature_key = None;

    let lid = addresses.jid("lid");
    (device.me, device.lid, device.account) = (Some(me), lid, stored);
    let signed = Node::new("device-identity").attr("key-index", identity.key_index()).bytes(account.encode_to_vec());
    let reply = Node::new("iq").attr("to", SERVER).attr("type", "result").attr("id", id);
    Ok(reply.nodes([Node::new("pair-device-sign").nodes([signed])]))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::protocol::{codec::tests::unhex, node::Content, noise::fake::pair, socket, socket::Wire};
    use libsignal_protocol::{KeyPair, PrivateKey};
    use serde_json::Value;
    use std::time::Duration;
    use tokio::time::timeout;

    /// `tests/fixtures/pairing.json` was made with Baileys.
    fn fixture() -> (Value, Device) {
        let fixture: Value = serde_json::from_str(include_str!("../../tests/fixtures/pairing.json")).unwrap();
        let keys = |name: &str| KeyPair::try_from(PrivateKey::deserialize(&unhex(&fixture[name])).unwrap()).unwrap();
        let device = Device {
            registration_id: 12345,
            noise: keys("noise"),
            identity: keys("identity"),
            signed_prekey: keys("signed_prekey"),
            signed_prekey_signature: unhex(&fixture["signature"]),
            adv_secret: unhex(&fixture["adv_secret"]).try_into().unwrap(),
            ..Device::generate().unwrap()
        };
        (fixture, device)
    }

    fn success(identity: Vec<u8>) -> Node {
        let addresses = Node::new("device").attr("jid", "911234567890:5@s.whatsapp.net").attr("lid", "99:5@lid");
        let pair = Node::new("pair-success").nodes([Node::new("device-identity").bytes(identity), addresses]);
        Node::new("iq").attr("id", 42).nodes([pair])
    }

    /// What a phone answers after scanning the QR code of a device with this secret and identity key.
    pub fn phone(secret: &[u8], identity: &KeyPair, signer: &KeyPair, account: &KeyPair) -> Node {
        let details = AdvDeviceIdentity { key_index: Some(3), ..Default::default() }.encode_to_vec();
        let signed = [&ACCOUNT, details.as_slice(), raw(&identity.public_key)].concat();
        let signature = signer.calculate_signature(&signed, &mut rng()).unwrap();
        let details = AdvSignedDeviceIdentity {
            details: Some(details),
            account_signature_key: Some(raw(&account.public_key).into()),
            account_signature: Some(signature.into()),
            device_signature: None,
        }
        .encode_to_vec();
        let mac = Hmac::<Sha256>::new_from_slice(secret).unwrap().chain_update(&details);
        let hmac = Some(mac.finalize().into_bytes().to_vec());
        success(AdvSignedDeviceIdentityHmac { details: Some(details), hmac, account_type: None }.encode_to_vec())
    }

    /// What Baileys sent, but with our `WEB_VERSION`, which has to be raised now and then.
    fn recorded(payload: &Value) -> Vec<u8> {
        let bytes = unhex(payload);
        let mut payload = ClientPayload::decode(bytes.as_slice()).unwrap();
        assert_eq!(payload.encode_to_vec(), bytes, "whatsapp.proto lacks a field");
        let version = payload.user_agent.as_mut().unwrap().app_version.as_mut().unwrap();
        let hash = |version: &user_agent::AppVersion| {
            Md5::digest(format!("{}.{}.{}", version.primary(), version.secondary(), version.tertiary())).to_vec()
        };
        let theirs = hash(version);
        let [primary, secondary, tertiary] = WEB_VERSION.map(Some);
        *version = user_agent::AppVersion { primary, secondary, tertiary };
        if let Some(pairing) = &mut payload.device_pairing_data {
            assert_eq!(pairing.build_hash.replace(hash(version)), Some(theirs));
        }
        payload.encode_to_vec()
    }

    #[test]
    fn introduces_itself_like_baileys() {
        let (fixture, device) = fixture();
        assert_eq!(registration(&device), recorded(&fixture["registration"]));
        assert_eq!(login(&"911234567890:5@s.whatsapp.net".parse().unwrap()), recorded(&fixture["login"]));
        assert_eq!(qr_text(b"2@ref+/=", &device), fixture["qr"]);
    }

    #[test]
    fn accepts_pairings_that_baileys_accepts() {
        for kind in ["normal", "hosted"] {
            let (fixture, mut device) = fixture();
            finish(&success(unhex(&fixture["pairings"][kind])), &mut device).unwrap();
            assert_eq!(device.lid, Some(Jid::new("99", "lid", 5)));
        }
    }

    #[test]
    fn links_to_the_phone_that_scanned_the_code() {
        let (mut device, account) = (Device::generate().unwrap(), pair());
        let reply = finish(&phone(&device.adv_secret, &device.identity, &account, &account), &mut device).unwrap();
        assert_eq!(device.me, Some(Jid::new("911234567890", "s.whatsapp.net", 5)));
        assert_eq!(device.lid, Some(Jid::new("99", "lid", 5)));

        let stored = AdvSignedDeviceIdentity::decode(device.account.as_slice()).unwrap();
        assert_eq!(stored.account_signature_key(), raw(&account.public_key));
        let ours = raw(&device.identity.public_key);
        let signed = [&DEVICE, stored.details(), ours, raw(&account.public_key)].concat();
        assert!(signed_by(ours, &signed, stored.device_signature()));

        assert_eq!([reply.get("to"), reply.get("type"), reply.get("id")], [Some(SERVER), Some("result"), Some("42")]);
        let sent = reply.child("pair-device-sign").unwrap().child("device-identity").unwrap();
        assert_eq!(sent.get("key-index"), Some("3"));
        let sent = AdvSignedDeviceIdentity::decode(sent.data()).unwrap();
        assert_eq!(sent, AdvSignedDeviceIdentity { account_signature_key: None, ..stored });
    }

    #[test]
    fn a_false_pairing_changes_nothing() {
        let (mut device, account, other) = (Device::generate().unwrap(), pair(), pair());
        let secret = device.adv_secret;
        let cases = [
            (phone(&[0; 32], &device.identity, &account, &account), "not confirmed"),
            (phone(&secret, &device.identity, &other, &account), "signature"),
            (phone(&secret, &other, &account, &account), "signature"),
            (success(vec![]), "not confirmed"),
            (Node::new("iq").attr("id", 1), "pair-success"),
        ];
        for (answer, reason) in cases {
            let error = finish(&answer, &mut device).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
            assert!(device.me.is_none() && device.lid.is_none() && device.account.is_empty());
        }
    }

    /// Tags, attribute names and sizes only: values may be secret.
    fn outline(node: &Node) -> String {
        let names: String = node.attrs.iter().map(|(name, _)| format!(" {name}")).collect();
        let content = match &node.content {
            Content::Nodes(nodes) => nodes.iter().map(outline).collect::<Vec<_>>().join(""),
            _ => format!("{} bytes", node.data().len()),
        };
        format!("<{}{names}>{content}</>", node.tag)
    }

    /// Talks to the real server, as a throwaway device that is never linked.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn live_server_offers_qr_codes() {
        let device = Device::generate().unwrap();
        let mut socket = socket::connect(&device.noise, &registration(&device), None).await.unwrap();
        let offer = loop {
            let node = timeout(Duration::from_secs(10), socket.recv()).await.unwrap().unwrap().expect("closed");
            println!("received {}", outline(&node));
            if node.tag == "failure" || node.tag == "stream:error" {
                panic!("refused: {:?}", node.attrs);
            }
            if node.child("pair-device").is_some() {
                break node;
            }
        };
        println!("offer type={:?} xmlns={:?} from={:?}", offer.get("type"), offer.get("xmlns"), offer.get("from"));
        let reply = Node::new("iq").attr("to", SERVER).attr("type", "result").attr("id", offer.need("id").unwrap());
        socket.send(&reply).await.unwrap();

        let refs: Vec<_> = offer.child("pair-device").unwrap().all("ref").collect();
        assert!(!refs.is_empty());
        for reference in &refs {
            let text = qr_text(reference.data(), &device);
            let fields: Vec<_> = text.split_once('#').unwrap().1.split(',').collect();
            println!("ref of {} bytes, QR text of {} with {} fields", reference.data().len(), text.len(), fields.len());
            assert_eq!(fields.len(), 5);
            assert_eq!(fields[1..4].iter().map(|key| key.len()).collect::<Vec<_>>(), [44, 44, 44]);
        }
        // An answer to a ping shows that the server can read what we send, and took our reply well.
        let ping = Node::new("iq").attr("id", 1).attr("to", "@s.whatsapp.net").attr("type", "get").attr("xmlns", "w:p");
        socket.send(&ping.nodes([Node::new("ping")])).await.unwrap();
        let pong = timeout(Duration::from_secs(10), socket.recv()).await.unwrap().unwrap().expect("closed");
        println!("received {}", outline(&pong));
        assert_eq!((pong.get("id"), pong.get("type")), (Some("1"), Some("result")));
        socket.close().await;
    }
}
