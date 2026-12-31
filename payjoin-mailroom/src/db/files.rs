use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures::future::{self, FutureExt};
use payjoin::directory::ShortId;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::fs::{self, File};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, Mutex};
use tracing::{trace, warn};

use crate::db::{Db as DbTrait, Error as DbError};

/// The maximum number of pending or populated mailbox entries.
///
/// Defaults to around 2e6, for a generous upper bound rounded up from ~2
/// mailboxes/tx, ~4K txs/block, and ~144 blocks/24h.
const DEFAULT_CAPACITY: usize = 1 << (1 + 12 + 8);

#[derive(Debug)]
struct V2WaitMapEntry {
    receiver: future::Shared<oneshot::Receiver<Arc<Vec<u8>>>>,
    sender: oneshot::Sender<Arc<Vec<u8>>>,
}

#[derive(Debug)]
struct V1WaitMapEntry {
    /// The V1 payload. Taken after the first read for data minimization —
    /// plaintext PSBTs should not linger in memory longer than needed.
    payload: Option<Arc<Vec<u8>>>,
    sender: oneshot::Sender<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct Mailboxes {
    capacity: usize,
    persistent_storage: DiskStorage,
    pending_v1: HashMap<ShortId, V1WaitMapEntry>,
    pending_v2: HashMap<ShortId, V2WaitMapEntry>,
    insert_order: VecDeque<(SystemTime, ShortId)>,
    ttl: Duration,
}

/// The outcome of [`DiskStorage::try_insert`].
#[derive(Debug, PartialEq, Eq)]
enum Insert {
    /// The mailbox was empty and now holds the contents, created at this time.
    Created(SystemTime),
    /// The mailbox already held these exact contents, created at this time.
    Existing(SystemTime),
    /// The mailbox already holds different contents, which are kept.
    Conflict,
}

#[derive(Debug)]
struct DiskStorage {
    dir: PathBuf,
    xor: Vec<u8>,
}

impl DiskStorage {
    async fn init(dir: PathBuf) -> io::Result<Self> {
        let tmp_dir = &dir.join("tmp");
        if fs::try_exists(tmp_dir).await? {
            // clear out any tempfiles from uncompleted writes
            fs::remove_dir_all(tmp_dir).await?;
        }
        fs::create_dir_all(tmp_dir).await?;

        // XOR data with a random pattern to obfuscate v1 requests
        // and writing malicious data such as virus fingerprints
        let xor: Vec<u8>;
        let xor_file = dir.join("xor.dat");
        if fs::try_exists(&xor_file).await? {
            xor = fs::read(xor_file).await?;
        } else {
            xor = OsRng.next_u64().to_ne_bytes().to_vec();
            let mut file = fs::File::create_new(xor_file).await?;
            file.write_all(&xor).await?;
            file.sync_all().await?;
        }

        Ok(Self { dir, xor })
    }

    fn mailbox_path(&self, id: &ShortId) -> PathBuf { self.dir.join(id.to_string()) }

    fn insert_mailbox_path(&self, id: &ShortId) -> PathBuf {
        self.dir.join("tmp").join(id.to_string())
    }

    async fn contains_key(&self, id: &ShortId) -> io::Result<bool> {
        fs::try_exists(self.mailbox_path(id)).await
    }

    async fn get(&self, id: &ShortId) -> io::Result<Option<(SystemTime, Vec<u8>)>> {
        // If the file doesn't exist, it's Ok(None), not Err
        let mut file = match File::open(self.mailbox_path(id)).await {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };

        let created = file.metadata().await?.created()?;

        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer).await?;
        self.xor_buffer(&mut buffer);

        Ok(Some((created, buffer)))
    }

    async fn try_insert(&self, id: &ShortId, contents: impl AsRef<[u8]>) -> io::Result<Insert> {
        let mailbox_path = self.mailbox_path(id);

        // Before attempting to write the file, check if it exists and fail
        // early. Otherwise the file will be written and only then linked into
        // the directory, so it will still be atomic but rejected data will be
        // written to disk and then discarded.
        if self.contains_key(id).await? {
            // Allow idempotent insertion if the contents are identical, in case
            // of OHTTP retries for the same e2e message.
            if let Ok(Some((created, existing_contents))) = self.get(id).await {
                if &existing_contents[..] == contents.as_ref() {
                    return Ok(Insert::Existing(created));
                }
            }

            return Ok(Insert::Conflict);
        }

        // Obfuscate the contents to avoid triggering antiviruses etc due to
        // malicious content.
        let mut buffer = contents.as_ref().to_vec();
        self.xor_buffer(&mut buffer);

        // Write the full contents to disk under a temp path
        let tmp_path = self.insert_mailbox_path(id);
        let mut file = fs::File::create_new(&tmp_path).await?;
        file.write_all(&buffer).await?;
        file.sync_data().await?;

        // Link the directory entry to the newly written file and unlink the
        // temporary entry (equivalent to rename() but without overwriting)
        let link_ret = fs::hard_link(&tmp_path, &mailbox_path).await;
        fs::remove_file(tmp_path).await?; // always unlink before returning

        // Return the creation time upon successful write
        match link_ret {
            Ok(()) => Ok(Insert::Created(file.metadata().await?.created()?)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Insert::Conflict),
            Err(e) => Err(e),
        }
    }

    fn xor_buffer(&self, buffer: &mut [u8]) {
        for (byte, &pattern) in buffer.iter_mut().zip(self.xor.iter().cycle()) {
            *byte ^= pattern;
        }
    }

    async fn remove(&self, id: &ShortId) -> io::Result<Option<()>> {
        match fs::remove_file(self.mailbox_path(id)).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Ok(()) => Ok(Some(())),
            Err(e) => Err(e),
        }
    }

    /// Returns the ShortId keys sorted by their creation time
    async fn insert_order(&self) -> io::Result<Vec<(SystemTime, ShortId)>> {
        // there's no need to stream this as it only happens once on startup
        // buffering to a vec simplifies any error handling
        let mut ids: Vec<(SystemTime, ShortId)> = Vec::default();

        let mut dir_entries = fs::read_dir(&self.dir).await?;
        while let Some(entry) = dir_entries.next_entry().await? {
            if let Some(file_name) = entry.file_name().to_str() {
                if let Ok(id) = ShortId::from_str(file_name) {
                    let ctime = entry.metadata().await?.created()?;
                    ids.push((ctime, id));
                }
            }
        }

        ids.sort_by_key(|&(ctime, _id)| ctime);

        Ok(ids)
    }
}

impl Mailboxes {
    async fn init(dir: PathBuf, ttl: Duration) -> io::Result<Self> {
        let storage = DiskStorage::init(dir).await?;
        let insert_order = storage.insert_order().await?.into();
        Ok(Self {
            persistent_storage: storage,
            insert_order,
            capacity: DEFAULT_CAPACITY,
            pending_v1: HashMap::default(),
            pending_v2: HashMap::default(),
            ttl,
        })
    }
}

#[derive(Clone, Debug)]
pub struct FilesDb {
    timeout: Duration,
    pub(crate) mailboxes: Arc<Mutex<Mailboxes>>,
}

impl FilesDb {
    pub async fn init(timeout: Duration, path: PathBuf, ttl: Duration) -> io::Result<Self> {
        Ok(Self { timeout, mailboxes: Arc::new(Mutex::new(Mailboxes::init(path, ttl).await?)) })
    }

    pub async fn prune(&self) -> io::Result<Duration> { self.mailboxes.lock().await.prune().await }

    pub async fn spawn_background_prune(&self) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                // TODO allow cancellation?
                let sleep_for =
                    { this.mailboxes.lock().await.prune().await.expect("disk storage failed") };
                tokio::time::sleep(sleep_for).await;
            }
        });
    }
}

impl DbTrait for FilesDb {
    type OperationalError = io::Error;
    async fn post_v2_payload(
        &self,
        id: &ShortId,
        payload: Vec<u8>,
    ) -> Result<Option<()>, DbError<Self::OperationalError>> {
        let mut guard = self.mailboxes.lock().await;
        Ok(guard.post_v2(id, payload).await?)
    }

    async fn wait_for_v2_payload(
        &self,
        id: &ShortId,
    ) -> Result<Arc<Vec<u8>>, DbError<Self::OperationalError>> {
        let receiver = {
            let mut guard = self.mailboxes.lock().await;

            if let Some(payload) = guard.read(id).await? {
                return Ok(payload);
            } else {
                guard.wait_v2(id).await?
            }
        };

        let ret = match tokio::time::timeout(self.timeout, receiver).await {
            Ok(payload) => Ok((payload.expect("receiver must not fail")).clone()),
            Err(elapsed) => Err(DbError::Timeout(elapsed)),
        };

        self.mailboxes.lock().await.maybe_cleanup_v2_waitmap(id);

        ret
    }

    async fn post_v1_request_and_wait_for_response(
        &self,
        id: &ShortId,
        payload: Vec<u8>,
    ) -> Result<Arc<Vec<u8>>, DbError<Self::OperationalError>> {
        let receiver = { self.mailboxes.lock().await.post_v1_req_and_wait(id, payload).await? };

        trace!("v1 sender waiting for v2 receiver's response");

        let ret = match tokio::time::timeout(self.timeout, receiver).await {
            Ok(payload) => Ok(Arc::new(payload.expect("receiver must not fail"))),
            Err(elapsed) => Err(DbError::Timeout(elapsed)),
        };

        // unconditionally clear the pending v1 entry. on timeout, the sender
        // will no longer be available to process any replies so there is no
        // point delivering the request to the receiver
        self.mailboxes.lock().await.pending_v1.remove(id);

        ret
    }

    async fn post_v1_response(
        &self,
        id: &ShortId,
        payload: Vec<u8>,
    ) -> Result<(), DbError<Self::OperationalError>> {
        let mut guard = self.mailboxes.lock().await;
        Ok(guard.post_v1_res(id, payload).await?)
    }
}

// The async methods here generally use &mut self, and therefore assume mutex
// ownership of the mailbox struct. this means they are supposed to return
// quickly. however, they will wait for sync() on write, as the implies minimum
// number of requests per second is only 25, holding the mutex while waiting for
// disk and thereby serializing all writes should be fine even without an SSD.
impl Mailboxes {
    async fn read(&mut self, id: &ShortId) -> io::Result<Option<Arc<Vec<u8>>>> {
        // V1 POST requests are only stored in memory since they are
        // unencrypted. Check this hash table first. Use take() for data
        // minimization — clear the plaintext payload after first read.
        if let Some(entry) = self.pending_v1.get_mut(id) {
            if let Some(payload) = entry.payload.take() {
                return Ok(Some(payload));
            }
        }

        // V2 requests are stored on disk
        if let Some((_created, payload)) = self.persistent_storage.get(id).await? {
            return Ok(Some(Arc::new(payload)));
        }

        Ok(None)
    }

    async fn has_capacity(&mut self) -> io::Result<bool> {
        self.maybe_prune().await?;
        Ok(self.len() < self.capacity)
    }

    async fn wait_v2(
        &mut self,
        id: &ShortId,
    ) -> Result<future::Shared<oneshot::Receiver<Arc<Vec<u8>>>>, Error> {
        if !self.has_capacity().await? {
            return Err(Error::OverCapacity);
        }

        if let Some(entry) = self.pending_v1.get(id) {
            if entry.payload.is_some() {
                return Err(Error::OverCapacity);
            }
            return Err(Error::AlreadyRead);
        }

        let receiver = self
            .pending_v2
            .entry(*id)
            .or_insert_with(|| {
                let (sender, receiver) = oneshot::channel::<Arc<Vec<u8>>>();
                let shared_receiver = receiver.shared();
                V2WaitMapEntry { sender, receiver: shared_receiver.clone() }
            })
            .receiver
            .clone();

        Ok(receiver)
    }

    fn maybe_cleanup_v2_waitmap(&mut self, id: &ShortId) {
        if let Some(entry) = self.pending_v2.get(id) {
            if entry.receiver.strong_count().unwrap_or(0) <= 1 {
                self.pending_v2.remove(id);
            }
        }
    }

    async fn post_v2(&mut self, id: &ShortId, payload: Vec<u8>) -> Result<Option<()>, Error> {
        // A BIP 78 request waiting in the mailbox is read in place of
        // anything posted after it, so the mailbox is occupied.
        if self.pending_v1.contains_key(id) {
            return Ok(None);
        }

        // A post to an occupied mailbox stores nothing, so it is answered even
        // when the store is full.
        if !self.has_capacity().await? && !self.persistent_storage.contains_key(id).await? {
            return Err(Error::OverCapacity);
        }

        let created = match self.persistent_storage.try_insert(id, &payload).await? {
            Insert::Created(created) => created,
            // The mailbox is already in insert_order, and a reader waiting on it
            // would have read it from disk.
            Insert::Existing(_) => return Ok(Some(())),
            Insert::Conflict => return Ok(None),
        };

        self.insert_order.push_back((created, *id));

        // If there are pending readers, satisfy them
        if let Some(pending) = self.pending_v2.remove(id) {
            trace!("notifying pending readers for {}", id);

            pending
                .sender
                .send(Arc::new(payload))
                .expect("sending on oneshot channel must succeed");
        }

        Ok(Some(()))
    }

    async fn post_v1_req_and_wait(
        &mut self,
        id: &ShortId,
        payload: Vec<u8>,
    ) -> Result<oneshot::Receiver<Vec<u8>>, Error> {
        // Edge case: pruning a v2 entry here can make room for this v1 insert,
        // so v1 writers may see effective capacity of n-1 instead of n.
        let has_capacity = self.has_capacity().await?;

        // Don't overwrite in flight requests, and refuse a mailbox that holds a
        // stored message, which the receiver would otherwise read in its place.
        if self.pending_v1.contains_key(id) || self.persistent_storage.contains_key(id).await? {
            return Err(Error::Occupied);
        }

        if !has_capacity {
            return Err(Error::OverCapacity);
        }

        let payload = Arc::new(payload);
        let (sender, receiver) = oneshot::channel::<Vec<u8>>();
        self.pending_v1.insert(*id, V1WaitMapEntry { payload: Some(payload.clone()), sender });

        // If there are pending readers, satisfy them with the payload
        // and clear the in-memory copy for data minimization
        if let Some(pending) = self.pending_v2.remove(id) {
            trace!("notifying pending readers for {} (v1 fallback)", id);
            pending.sender.send(payload.clone()).expect("sending on oneshot channel must succeed");
            if let Some(entry) = self.pending_v1.get_mut(id) {
                entry.payload.take();
            }
        }

        Ok(receiver)
    }

    async fn remove(&mut self, id: &ShortId) -> io::Result<Option<()>> {
        self.persistent_storage.remove(id).await
    }

    async fn post_v1_res(&mut self, id: &ShortId, payload: Vec<u8>) -> Result<(), Error> {
        match self.pending_v1.remove(id) {
            None => Err(Error::V1SenderUnavailable),
            Some(V1WaitMapEntry { sender, .. }) =>
                sender.send(payload).map_err(|_| Error::V1SenderUnavailable),
        }
    }

    fn len(&self) -> usize {
        self.insert_order.len() + self.pending_v1.len() + self.pending_v2.len()
    }

    async fn maybe_prune(&mut self) -> io::Result<Duration> {
        // TODO make this lazier, once per time interval, or once per n checks
        // or both
        self.prune().await
    }

    /// Clean out the mailboxes.
    ///
    /// Since we use a mutex and not a concurrent hashmap, there's currently
    /// no benefit to putting this in a background task.
    ///
    /// Furthermore, to improve privacy and resist mailbox enumeration, we prune
    /// expired entries eagerly.
    async fn prune(&mut self) -> io::Result<Duration> {
        trace!("pruning");
        let now = SystemTime::now();

        debug_assert!(self.pending_v1.iter().all(|(_, v)| !v.sender.is_closed()));

        // Prune in flight requests, these can persist in the case of an incomplete session
        self.pending_v2.retain(|_, v| v.receiver.strong_count().unwrap_or(0) > 1);

        // Prune any expired mailboxes
        while let Some((created, id)) = self.insert_order.front().cloned() {
            if created + self.ttl < now {
                _ = self.insert_order.pop_front();
                if self.remove(&id).await?.is_none() {
                    warn!("Mailbox file missing during prune; possible external deletion or disk error");
                } else {
                    trace!("Pruned old mailbox {id}");
                }
            } else {
                break;
            }
        }

        Ok(self.next_prune())
    }

    fn next_prune(&mut self) -> Duration {
        self.insert_order
            .front()
            .map(|(created, _id)| {
                self.ttl
                    .checked_sub(created.elapsed().expect("system clock moved back"))
                    .unwrap_or(self.ttl)
            })
            .unwrap_or(self.ttl)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Operation rejected due to lack of capacity
    OverCapacity,

    /// The mailbox already holds a message or an in flight V1 request
    Occupied,

    /// Indicates receiver already consumed the plaintext V1 request payload
    AlreadyRead,

    /// Indicates the sender that was waiting for the reply is no longer there
    V1SenderUnavailable,

    IO(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self { Self::IO(e) }
}

// FIXME why isn't this sufficient for ?, necessitating ugly map_err(into)?
impl From<Error> for DbError<std::io::Error> {
    fn from(val: Error) -> DbError<io::Error> {
        match val {
            Error::V1SenderUnavailable => DbError::V1SenderUnavailable,
            Error::OverCapacity => DbError::OverCapacity,
            Error::Occupied => DbError::Occupied,
            Error::AlreadyRead => DbError::AlreadyRead,
            Error::IO(e) => DbError::Operational(e),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IO(e) => Some(e),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use Error::*;
        match self {
            OverCapacity => "Database over capacity".fmt(f),
            Occupied => "Mailbox occupied".fmt(f),
            AlreadyRead => "Mailbox payload already read".fmt(f),
            V1SenderUnavailable => "Sender no longer connected".fmt(f),
            IO(e) => write!(f, "Internal Error: {e}"),
        }
    }
}

impl crate::db::SendableError for Error {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use payjoin::directory::ShortId;
    use tokio::fs;

    use crate::db::files::{DiskStorage, Insert};
    use crate::db::{Db as DbTrait, Error as DbError, FilesDb};

    #[tokio::test]
    async fn test_disk_storage_initialization() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(
            !dir.path().join("tmp").exists(),
            "tmp subdirectory should not have been created yet"
        );

        let xor_pattern = {
            let storage = DiskStorage::init(dir.path().to_owned())
                .await
                .expect("initializing storage directory should succeed");

            assert!(dir.path().join("tmp").exists(), "tmp subdirectory should have been created");
            assert!(
                dir.path().join("xor.dat").exists(),
                "random obfuscation pattern should have been generated"
            );

            fs::write(dir.path().join("tmp").join("blah"), "junk").await?;

            storage.xor
        };

        assert!(
            dir.path().join("tmp").join("blah").exists(),
            "temp file should not have been cleared yet"
        );
        let storage = DiskStorage::init(dir.path().to_owned())
            .await
            .expect("initializing storage directory should succeed");

        assert!(
            !dir.path().join("tmp").join("blah").exists(),
            "temp file should have been cleared"
        );

        assert_eq!(storage.xor, xor_pattern, "xor pattern loaded from file");

        Ok(())
    }

    #[tokio::test]
    async fn test_disk_storage_mailboxes() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let storage = DiskStorage::init(dir.path().to_owned())
            .await
            .expect("initializing storage directory should succeed");

        let id1 = ShortId::try_from(&(b"12345678")[..]).unwrap();
        let id2 = ShortId::try_from(&(b"87654321")[..]).unwrap();

        assert!(!storage
            .contains_key(&id1)
            .await
            .expect("checking mailbox existence should not error"));
        assert!(!storage
            .contains_key(&id2)
            .await
            .expect("checking mailbox existence should not error"));
        assert!(matches!(storage.get(&id1).await, Ok(None)));
        assert!(matches!(storage.get(&id2).await, Ok(None)));

        let contents1 = b"OH HAI";
        let contents2 = b"HI FREN";

        let Insert::Created(created1) =
            storage.try_insert(&id1, contents1).await.expect("writing should succeed")
        else {
            panic!("writing should return a creation time");
        };

        match storage.get(&id1).await {
            Ok(Some((got_created, got_contents))) => {
                assert_eq!(got_created, created1.to_owned());
                assert_eq!(got_contents, contents1.to_owned());
            }
            e => {
                e.expect("retrieval should work");
            }
        };

        assert!(matches!(storage.get(&id2).await, Ok(None)));

        assert_eq!(
            storage
                .try_insert(&id1, contents2)
                .await
                .expect("writing a second time should not fail with IO error"),
            Insert::Conflict,
            "writing a second time should be rejected",
        );

        assert_eq!(
            storage.try_insert(&id1, contents1).await.expect("idempotent write should not fail"),
            Insert::Existing(created1),
            "idempotent write should have the same creation time",
        );

        tokio::time::sleep(Duration::from_millis(1)).await;

        let Insert::Created(created2) =
            storage.try_insert(&id2, contents2).await.expect("writing should succeed")
        else {
            panic!("writing should return a creation time");
        };

        assert!(created1 < created2, "creation times should be ordered as expected");

        assert_eq!(
            storage.insert_order().await.expect("enumeration should succeed"),
            vec![(created1, id1), (created2, id2)],
            "enumeration should return expected keys and creation times",
        );

        let mut file_contents =
            fs::read(storage.mailbox_path(&id1)).await.expect("mailbox file should be readable");

        assert_eq!(file_contents.len(), contents1.len(), "file data should have the right length");
        assert_ne!(file_contents, contents1, "file data should be obfuscated");

        storage.xor_buffer(&mut file_contents[..]);
        assert_eq!(file_contents, contents1, "deobfuscation should recover contents");

        storage.remove(&id1).await.expect("removing an existing mailbox should succeed");
        assert!(
            !storage.contains_key(&id1).await.expect("checking existence should not error"),
            "mailbox file should no longer exist"
        );
        storage.remove(&id1).await.expect("removing a non-existing mailbox should still not error");

        assert_eq!(
            storage.insert_order().await.expect("enumeration should succeed"),
            vec![(created2, id2)],
            "enumeration should return expected keys and creation times",
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_mailbox_storage() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_millis(10),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");

        let id = ShortId([0u8; 8]);
        let contents = b"foo bar";
        db.post_v2_payload(&id, contents.to_vec())
            .await
            .expect("posting payload should succeed")
            .expect("contents should be accepted");

        let res = db.wait_for_v2_payload(&id).await.expect("waiting for payload should succeed");
        assert_eq!(&res[..], contents, "posted payload should be retrievable");

        Ok(())
    }

    /// Reposting the payload a mailbox holds succeeds without tracking the
    /// mailbox again, so it counts once toward capacity and is pruned once.
    #[tokio::test]
    async fn test_identical_repost_is_tracked_once() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = FilesDb::init(
            Duration::from_millis(10),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");
        let id = ShortId([0u8; 8]);

        for _ in 0..2 {
            db.post_v2_payload(&id, b"foo bar".to_vec())
                .await
                .expect("posting payload should succeed")
                .expect("identical contents should be accepted");
        }
        assert!(
            db.post_v2_payload(&id, b"baz".to_vec())
                .await
                .expect("posting payload should succeed")
                .is_none(),
            "different contents should be rejected"
        );

        let guard = db.mailboxes.lock().await;
        assert_eq!(guard.insert_order.len(), 1, "the mailbox should be tracked once");
        assert_eq!(guard.len(), 1, "the mailbox should count once toward capacity");

        Ok(())
    }

    #[tokio::test]
    async fn test_v2_wait() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_millis(1),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");

        let id = ShortId([0u8; 8]);
        let contents = b"foo bar";

        match db.wait_for_v2_payload(&id).await {
            Err(DbError::Timeout(_)) => {}
            res => panic!("expected timeout, got {res:?}"),
        }

        let read_task1 = tokio::spawn({
            let db = db.clone();
            async move { db.wait_for_v2_payload(&id).await }
        });
        let read_task2 = tokio::spawn({
            let db = db.clone();
            async move { db.wait_for_v2_payload(&id).await }
        });

        db.post_v2_payload(&id, contents.to_vec())
            .await
            .expect("posting payload should succeed")
            .expect("contents should be accepted");

        let res = read_task1
            .await
            .expect("joining task should succeed")
            .expect("waiting for payload should succeed");
        assert_eq!(&res[..], contents, "posted payload should be retrievable");

        let res = read_task2
            .await
            .expect("joining task should succeed")
            .expect("waiting for payload should succeed");
        assert_eq!(&res[..], contents, "posted payload should be retrievable");

        assert!(
            db.post_v2_payload(&id, b"something else".to_vec())
                .await
                .expect("posting payload should succeed")
                .is_none(),
            "duplicate POST should be rejected"
        );

        let res = db.wait_for_v2_payload(&id).await.expect("reading payload should succeed");
        assert_eq!(&res[..], contents, "posted payload should be retrievable");

        Ok(())
    }

    #[tokio::test]
    async fn test_v1_wait() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = Arc::new(
            FilesDb::init(
                Duration::from_millis(1),
                dir.path().to_owned(),
                Duration::from_secs(60 * 60 * 24 * 7),
            )
            .await
            .expect("initializing mailbox database should succeed"),
        );

        let id = ShortId([0u8; 8]);

        let v1_sender_task = tokio::spawn({
            let db = db.clone();
            async move { db.post_v1_request_and_wait_for_response(&id, b"request".to_vec()).await }
        });

        let res = db.wait_for_v2_payload(&id).await.expect("reading payload should succeed");
        assert_eq!(&res[..], b"request", "in flight v1 request should be retrievable");

        assert!(
            matches!(
                db.post_v1_request_and_wait_for_response(&id, b"different request".to_vec()).await,
                Err(DbError::Occupied),
            ),
            "second v1 sender with the same shortid should be rejected while request is in flight",
        );

        db.post_v1_response(&id, b"response".to_vec())
            .await
            .expect("posting payload should succeed");

        let res = v1_sender_task
            .await
            .expect("joining task should succeed")
            .expect("waiting for payload should succeed");
        assert_eq!(&res[..], b"response", "should be response from v2 receiver");

        assert!(
            matches!(
                db.post_v1_response(&id, b"response".to_vec()).await,
                Err(DbError::V1SenderUnavailable)
            ),
            "posting without a v1 sender waiting should fail"
        );

        Ok(())
    }

    /// A V1 POST to a mailbox that holds a stored message is refused, so the
    /// receiver reads the stored message and the V1 payload is never kept.
    #[tokio::test]
    async fn test_v1_request_to_stored_mailbox_is_refused() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = FilesDb::init(
            Duration::from_millis(50),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");
        let id = ShortId([0u8; 8]);

        db.post_v2_payload(&id, b"stored".to_vec())
            .await
            .expect("posting payload should succeed")
            .expect("the mailbox should have been empty");
        assert!(
            matches!(
                db.post_v1_request_and_wait_for_response(&id, b"request".to_vec()).await,
                Err(DbError::Occupied)
            ),
            "a V1 POST to a stored mailbox should be refused"
        );
        assert!(db.mailboxes.lock().await.pending_v1.is_empty(), "no V1 request should be kept");

        let res = db.wait_for_v2_payload(&id).await.expect("reading payload should succeed");
        assert_eq!(&res[..], b"stored", "the stored message should be read");

        Ok(())
    }

    /// A V2 POST to a mailbox where a V1 request waits is refused, since the
    /// reader would get the V1 request in its place.
    #[tokio::test]
    async fn test_v2_post_to_pending_v1_mailbox_is_refused() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = FilesDb::init(
            Duration::from_secs(5),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");
        let id = ShortId([0u8; 8]);

        let v1 = tokio::spawn({
            let db = db.clone();
            async move { db.post_v1_request_and_wait_for_response(&id, b"request".to_vec()).await }
        });
        while !db.mailboxes.lock().await.pending_v1.contains_key(&id) {
            tokio::task::yield_now().await;
        }

        assert_eq!(
            db.post_v2_payload(&id, b"message".to_vec()).await.expect("posting should succeed"),
            None,
            "a V2 POST to a mailbox with a waiting V1 request should conflict"
        );
        let res = db.wait_for_v2_payload(&id).await.expect("reading payload should succeed");
        assert_eq!(&res[..], b"request");
        assert!(db.mailboxes.lock().await.persistent_storage.get(&id).await?.is_none());

        db.post_v1_response(&id, b"response".to_vec()).await.expect("responding should succeed");
        assert_eq!(
            &v1.await.unwrap().expect("the V1 sender should get the response")[..],
            b"response"
        );
        Ok(())
    }

    /// With nothing stored, a V1 POST is still delivered to the reader.
    #[tokio::test]
    async fn test_v1_request_is_read_from_empty_mailbox() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Arc::new(
            FilesDb::init(
                Duration::from_millis(500),
                dir.path().to_owned(),
                Duration::from_secs(60 * 60 * 24 * 7),
            )
            .await
            .expect("initializing mailbox database should succeed"),
        );
        let id = ShortId([0u8; 8]);

        let v1_sender_task = tokio::spawn({
            let db = db.clone();
            async move { db.post_v1_request_and_wait_for_response(&id, b"request".to_vec()).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let res = db.wait_for_v2_payload(&id).await.expect("reading payload should succeed");
        assert_eq!(&res[..], b"request", "the V1 request should be read");

        db.post_v1_response(&id, b"response".to_vec())
            .await
            .expect("posting response should succeed");
        let res = v1_sender_task
            .await
            .expect("joining task should succeed")
            .expect("v1 sender should get response");
        assert_eq!(&res[..], b"response");

        Ok(())
    }

    #[tokio::test]
    async fn test_v1_data_minimization() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = Arc::new(
            FilesDb::init(
                Duration::from_millis(500),
                dir.path().to_owned(),
                Duration::from_secs(60 * 60 * 24 * 7),
            )
            .await
            .expect("initializing mailbox database should succeed"),
        );

        let id = ShortId([0u8; 8]);

        // Spawn v1 sender in background
        let v1_sender_task = tokio::spawn({
            let db = db.clone();
            async move { db.post_v1_request_and_wait_for_response(&id, b"request".to_vec()).await }
        });

        // Small delay to let v1 request post
        tokio::time::sleep(Duration::from_millis(10)).await;

        // First read should return the payload
        let res = db.wait_for_v2_payload(&id).await.expect("first read should succeed");
        assert_eq!(&res[..], b"request", "first read should return the payload");

        // Subsequent reads should not return the plaintext payload again.
        assert!(
            matches!(db.wait_for_v2_payload(&id).await, Err(DbError::AlreadyRead)),
            "subsequent reads should indicate the payload was already consumed"
        );

        // Verify the payload was cleared from memory by checking directly
        {
            let guard = db.mailboxes.lock().await;
            let entry = guard.pending_v1.get(&id);
            assert!(
                entry.is_none_or(|e| e.payload.is_none()),
                "v1 payload should have been cleared after first read"
            );
        }

        // V1 response flow should still work even after payload was cleared
        db.post_v1_response(&id, b"response".to_vec())
            .await
            .expect("posting response should succeed");

        let res = v1_sender_task
            .await
            .expect("joining task should succeed")
            .expect("v1 sender should get response");
        assert_eq!(&res[..], b"response", "v1 sender should receive the response");

        Ok(())
    }

    // Simulate elapsed time deterministically by shifting stored timestamps
    // backward instead of sleeping. tokio::time::pause() can't be used because
    // prune compares against SystemTime (timestamps originate from disk).
    #[tokio::test]
    async fn test_prune() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_millis(2),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("initializing mailbox database should succeed");

        let ttl = Duration::from_secs(600);

        {
            let mut guard = db.mailboxes.lock().await;
            guard.capacity = 2;
            guard.ttl = ttl;
        }

        assert_eq!(db.mailboxes.lock().await.len(), 0);
        db.prune().await.expect("pruning should not fail");
        assert_eq!(db.mailboxes.lock().await.len(), 0);

        let id = ShortId([0u8; 8]);
        let contents = b"fooo";

        // Pending v2 waiter that times out should be cleaned up by prune
        let read_task1 = tokio::spawn({
            let db = db.clone();
            async move { db.wait_for_v2_payload(&id).await }
        });

        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(db.mailboxes.lock().await.len(), 1);

        match read_task1.await.expect("joining should succeed") {
            Err(DbError::Timeout(_)) => {}
            res => panic!("expected timeout, got {res:?}"),
        }

        db.prune().await.expect("pruning should not fail");
        assert_eq!(db.mailboxes.lock().await.len(), 0);

        // Post a v2 payload — should survive immediate prune (TTL not elapsed)
        db.post_v2_payload(&id, contents.to_vec())
            .await
            .expect("posting payload should succeed")
            .expect("contents should be accepted");

        assert_eq!(db.mailboxes.lock().await.len(), 1);
        db.prune().await.expect("pruning should not fail");
        assert_eq!(db.mailboxes.lock().await.len(), 1);

        // Shift insert timestamps past ttl
        {
            let mut guard = db.mailboxes.lock().await;
            for (ts, _) in guard.insert_order.iter_mut() {
                *ts -= ttl + Duration::from_secs(1);
            }
        }

        assert_eq!(db.mailboxes.lock().await.len(), 1);
        db.prune().await.expect("pruning should not fail");
        assert_eq!(db.mailboxes.lock().await.len(), 0);

        // Empty db should remain empty after prune
        db.prune().await.expect("pruning should not fail");
        assert_eq!(db.mailboxes.lock().await.len(), 0);

        Ok(())
    }

    async fn assert_all_paths_over_capacity(db: &FilesDb) {
        let id = ShortId([0; 8]);

        assert!(matches!(
            db.post_v2_payload(&id, b"data".to_vec()).await,
            Err(DbError::OverCapacity)
        ));

        assert!(matches!(
            db.post_v1_request_and_wait_for_response(&id, b"data".to_vec()).await,
            Err(DbError::OverCapacity)
        ));

        assert!(matches!(db.wait_for_v2_payload(&id).await, Err(DbError::OverCapacity)));
    }

    #[tokio::test]
    async fn test_capacity_post_v2() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_millis(2),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await?;

        db.mailboxes.lock().await.capacity = 3;

        for i in 1..=3 {
            db.post_v2_payload(&ShortId([i; 8]), b"data".to_vec()).await.unwrap();
        }

        assert_all_paths_over_capacity(&db).await;

        Ok(())
    }

    /// A full store still answers a post to a mailbox it holds, since the post
    /// stores nothing new.
    #[tokio::test]
    async fn test_repost_at_capacity() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_millis(2),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await?;

        db.mailboxes.lock().await.capacity = 1;

        let id = ShortId([1; 8]);
        db.post_v2_payload(&id, b"data".to_vec()).await.unwrap();

        assert!(matches!(db.post_v2_payload(&id, b"data".to_vec()).await, Ok(Some(()))));
        assert!(matches!(db.post_v2_payload(&id, b"other".to_vec()).await, Ok(None)));
        assert_all_paths_over_capacity(&db).await;
        assert_eq!(db.mailboxes.lock().await.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn test_capacity_post_v1_req_and_wait() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_secs(60),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await?;

        db.mailboxes.lock().await.capacity = 3;

        for i in 1..=3 {
            let db = db.clone();
            tokio::spawn(async move {
                let _ = db
                    .post_v1_request_and_wait_for_response(&ShortId([i; 8]), b"data".to_vec())
                    .await;
            });
        }

        // wait until all tasks start working
        while db.mailboxes.lock().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        assert_all_paths_over_capacity(&db).await;

        Ok(())
    }

    #[tokio::test]
    async fn test_capacity_wait_v2() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;

        let db = FilesDb::init(
            Duration::from_secs(60),
            dir.path().to_owned(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await?;

        db.mailboxes.lock().await.capacity = 3;

        for i in 1..=3 {
            let db = db.clone();
            tokio::spawn(async move {
                let _ = db.wait_for_v2_payload(&ShortId([i; 8])).await;
            });
        }

        // wait until all tasks start working
        while db.mailboxes.lock().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        assert_all_paths_over_capacity(&db).await;

        Ok(())
    }
}
