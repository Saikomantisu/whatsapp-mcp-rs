//! This device's keys and Signal sessions, in one private SQLite file.
use super::jid::Jid;
use anyhow::{Context, Result};
use libsignal_protocol::{KeyPair, PrivateKey};
use rand::{Rng, TryRngCore, rand_core::UnwrapErr, rngs::OsRng};
use rusqlite::{Connection, Row, Transaction, TransactionBehavior, params};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Without `fullfsync`, macOS leaves the last writes in the drive's cache, where a power cut loses them.
pub const SETTINGS: &str = "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;";

/// `prekey.state`: 1 was offered to the server, 2 is published. `name` is an address without its device.
/// `person` holds the LID of every phone number we know it for.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device (
    id INTEGER PRIMARY KEY, registration_id INTEGER NOT NULL, noise BLOB NOT NULL, identity BLOB NOT NULL,
    signed_prekey_id INTEGER NOT NULL, signed_prekey BLOB NOT NULL, signed_prekey_signature BLOB NOT NULL,
    adv_secret BLOB NOT NULL, me TEXT, lid TEXT, account BLOB NOT NULL, routing BLOB, last_prekey INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS prekey (id INTEGER PRIMARY KEY, record BLOB NOT NULL, state INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS session (
    name TEXT NOT NULL, device INTEGER NOT NULL, record BLOB NOT NULL, PRIMARY KEY (name, device));
CREATE TABLE IF NOT EXISTS person (phone TEXT PRIMARY KEY, lid TEXT NOT NULL);";

/// Puts sessions where `Keys::address` looks for them. Earlier versions kept those with devices hosted by Meta under
/// names of their own, and left some under a number whose LID was known.
const TIDY: &str = "
UPDATE OR IGNORE session SET name = replace(name, '@hosted.lid', '@lid') WHERE name LIKE '%@hosted.lid';
UPDATE OR IGNORE session SET name = replace(name, '@hosted', '@s.whatsapp.net') WHERE name LIKE '%@hosted';
UPDATE OR IGNORE session SET name = (SELECT lid FROM person WHERE phone = name)
    WHERE name IN (SELECT phone FROM person);
DELETE FROM session WHERE name IN (SELECT phone FROM person);";

/// Who this device is. Created once, then filled in when it gets linked.
#[derive(Clone)]
pub struct Device {
    pub registration_id: u32,
    pub noise: KeyPair,
    pub identity: KeyPair,
    pub signed_prekey_id: u32,
    pub signed_prekey: KeyPair,
    /// Signature by `identity` over the signed prekey's 33-byte public key.
    pub signed_prekey_signature: Vec<u8>,
    /// Shared with the phone through the QR code only.
    pub adv_secret: [u8; 32],
    /// Our own address by phone number, with device part. None until linked.
    pub me: Option<Jid>,
    /// Our own address by LID, with device part.
    pub lid: Option<Jid>,
    /// Encoded `ADVSignedDeviceIdentity` including the account key and our signature, sent along with first messages.
    pub account: Vec<u8>,
    pub routing: Option<Vec<u8>>,
}

impl Device {
    pub(super) fn generate() -> Result<Self> {
        let identity = KeyPair::generate(&mut rng());
        let signed_prekey = KeyPair::generate(&mut rng());
        let signature = identity.calculate_signature(&signed_prekey.public_key.serialize(), &mut rng())?;
        Ok(Self {
            registration_id: rng().random_range(1..=16380), // the range WhatsApp Web uses
            noise: KeyPair::generate(&mut rng()),
            identity,
            signed_prekey_id: 1,
            signed_prekey,
            signed_prekey_signature: signature.into_vec(),
            adv_secret: rng().random(),
            me: None,
            lid: None,
            account: Vec::new(),
            routing: None,
        })
    }

    fn read(row: &Row) -> Result<Self> {
        let pair =
            |column| -> Result<KeyPair> { Ok(PrivateKey::deserialize(&row.get::<_, Vec<u8>>(column)?)?.try_into()?) };
        let jid = |column| row.get::<_, Option<String>>(column)?.map(|jid| jid.parse()).transpose();
        Ok(Self {
            registration_id: row.get("registration_id")?,
            noise: pair("noise")?,
            identity: pair("identity")?,
            signed_prekey_id: row.get("signed_prekey_id")?,
            signed_prekey: pair("signed_prekey")?,
            signed_prekey_signature: row.get("signed_prekey_signature")?,
            adv_secret: row.get("adv_secret")?,
            me: jid("me")?,
            lid: jid("lid")?,
            account: row.get("account")?,
            routing: row.get("routing")?,
        })
    }
}

/// Owned by one task: it can move between threads but not be shared.
pub struct Keys {
    pub(super) db: Connection,
}

impl Keys {
    /// Opens the file, creating it and a fresh device when it does not exist.
    pub fn open(path: &Path) -> Result<Self> {
        let shown = path.display();
        // SQLite copies this file's permissions to the ones it puts beside it, so it has to be private first.
        let file = OpenOptions::new().create(true).append(true).mode(0o600).open(path);
        file.with_context(|| format!("cannot open the keys file {shown}"))?;
        for side in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(side);
            match fs::set_permissions(&name, Permissions::from_mode(0o600)) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        let keys = Self { db: Connection::open(path)? };
        keys.db.execute_batch(SETTINGS).with_context(|| format!("cannot use the keys file {shown}"))?;
        keys.tx(|| {
            keys.db.execute_batch(SCHEMA)?;
            keys.db.execute_batch(TIDY)?;
            let exists = keys.db.query_row("SELECT count(*) FROM device", [], |row| row.get::<_, bool>(0))?;
            if exists { Ok(()) } else { keys.save_device(&Device::generate()?) }
        })?;
        Ok(keys)
    }

    pub fn device(&self) -> Result<Device> {
        let mut query = self.db.prepare_cached("SELECT * FROM device")?;
        query.query_and_then([], Device::read)?.next().context("the keys file holds no device")?
    }

    pub fn save_device(&self, device: &Device) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO device VALUES
             (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, coalesce((SELECT last_prekey FROM device), 0))",
            params![
                device.registration_id,
                device.noise.private_key.serialize(),
                device.identity.private_key.serialize(),
                device.signed_prekey_id,
                device.signed_prekey.private_key.serialize(),
                device.signed_prekey_signature,
                device.adv_secret,
                device.me.as_ref().map(Jid::to_string),
                device.lid.as_ref().map(Jid::to_string),
                device.account,
                device.routing,
            ],
        )?;
        Ok(())
    }

    /// Runs `work` so that everything it changes here is kept, or nothing if it fails.
    /// Inside another `tx`, the changes are kept only once the outer one succeeds too.
    pub fn tx<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.db.is_autocommit() {
            // Dropped without a commit, on an error or a panic, it rolls back.
            let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
            let value = work()?;
            tx.commit()?;
            return Ok(value);
        }
        self.db.execute_batch("SAVEPOINT nested")?;
        let result = work();
        self.db.execute_batch(if result.is_ok() { "RELEASE nested" } else { "ROLLBACK TO nested; RELEASE nested" })?;
        result
    }
}

pub(super) fn rng() -> UnwrapErr<OsRng> {
    OsRng.unwrap_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn count(keys: &Keys) -> u32 {
        keys.db.query_row("SELECT count(*) FROM session", [], |row| row.get(0)).unwrap()
    }
    fn add(keys: &Keys) -> Result<()> {
        keys.db.execute("INSERT INTO session VALUES ('a', (SELECT count(*) FROM session), x'00')", [])?;
        Ok(())
    }

    #[test]
    fn creates_a_device_once_and_keeps_changes() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("keys.db");
        let mut device = Keys::open(&path).unwrap().device().unwrap();
        assert!((1..=16380).contains(&device.registration_id));
        let signed = device.signed_prekey.public_key.serialize();
        assert_eq!(signed.len(), 33);
        assert!(device.identity.public_key.verify_signature(&signed, &device.signed_prekey_signature));
        assert!(device.me.is_none() && device.lid.is_none() && device.account.is_empty() && device.routing.is_none());

        device.me = Some("911234567890:12@s.whatsapp.net".parse().unwrap());
        device.lid = Some("5550001:12@lid".parse().unwrap());
        device.account = vec![1, 2, 3];
        device.routing = Some(vec![4]);
        Keys::open(&path).unwrap().save_device(&device).unwrap();

        let keys = Keys::open(&path).unwrap();
        let again = keys.device().unwrap();
        assert_eq!(again.registration_id, device.registration_id);
        for (a, b) in [
            (&again.noise, &device.noise),
            (&again.identity, &device.identity),
            (&again.signed_prekey, &device.signed_prekey),
        ] {
            assert_eq!((a.public_key, a.private_key.serialize()), (b.public_key, b.private_key.serialize()));
        }
        assert_eq!((again.signed_prekey_id, again.adv_secret), (device.signed_prekey_id, device.adv_secret));
        assert_eq!(again.signed_prekey_signature, device.signed_prekey_signature);
        assert_eq!((again.me, again.lid), (device.me, device.lid));
        assert_eq!((again.account, again.routing), (device.account, device.routing));

        let setting = |name| keys.db.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0));
        assert_eq!(setting("journal_mode"), Ok("wal".to_string()));
        let setting = |name| keys.db.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0));
        assert_eq!((setting("synchronous"), setting("fullfsync")), (Ok(2), Ok(1)));
    }

    #[test]
    fn only_the_owner_can_read_the_files() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("keys.db");
        let modes = || {
            let files = fs::read_dir(folder.path()).unwrap().map(|file| file.unwrap());
            files.map(|file| file.metadata().unwrap().permissions().mode() & 0o777).collect::<Vec<_>>()
        };
        let keys = Keys::open(&path).unwrap();
        assert_eq!(modes(), [0o600; 3], "the file, its -wal and its -shm");
        for side in ["", "-wal", "-shm"] {
            let file = folder.path().join(format!("keys.db{side}"));
            fs::set_permissions(file, Permissions::from_mode(0o644)).unwrap();
        }
        let _second = Keys::open(&path).unwrap();
        assert_eq!(modes(), [0o600; 3], "tightened again");
        drop(keys);
    }

    #[test]
    fn refuses_a_file_that_is_something_else() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("keys.db");
        fs::write(&path, "not a database, and long enough to be recognised as such".repeat(20)).unwrap();
        assert!(Keys::open(&path).is_err());
        assert!(fs::read_to_string(&path).unwrap().starts_with("not a database"));
    }

    #[test]
    fn a_transaction_keeps_everything_or_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let keys = Keys::open(&folder.path().join("keys.db")).unwrap();
        let fail = || -> Result<()> {
            add(&keys)?;
            anyhow::bail!("no")
        };
        assert_eq!(keys.tx(fail).unwrap_err().to_string(), "no");
        assert_eq!(count(&keys), 0, "an error undoes it");

        let panic = catch_unwind(AssertUnwindSafe(|| {
            keys.tx(|| {
                add(&keys)?;
                keys.tx(|| -> Result<()> { panic!("inside") })
            })
        }));
        assert!(panic.is_err());
        assert_eq!(count(&keys), 0, "a panic undoes it");

        let nested = keys.tx(|| {
            keys.tx(|| add(&keys))?;
            fail()
        });
        assert!(nested.is_err());
        assert_eq!(count(&keys), 0, "an outer error undoes what an inner one finished");

        keys.tx(|| {
            add(&keys)?;
            assert!(keys.tx(fail).is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(count(&keys), 1, "an inner error undoes only the inner part");
        assert!(keys.db.is_autocommit());
    }
}
