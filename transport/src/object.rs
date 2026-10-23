//! Object identifiers and object sources.
//!
//! An object is requested by one of:
//!
//! * `name:<path>`: a `/`-separated path relative to the server's root directory (or the name of
//!   an in-memory object registered by the embedding application);
//! * `sha256:<hex>`: content addressing by SHA-256 digest;
//! * `random:<seed>:<size>`: a deterministic pseudo-random byte stream for benchmarking. Both
//!   peers can generate it independently, so the receiver verifies every decoded block without
//!   storing the stream.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::util::{parse_size, read_exact_at};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub enum ObjectId {
    Name(String),
    Sha256([u8; 32]),
    Random { seed: u64, size: u64 },
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObjectId::Name(name) => write!(f, "name:{name}"),
            ObjectId::Sha256(digest) => write!(f, "sha256:{}", hex::encode(digest)),
            ObjectId::Random { seed, size } => write!(f, "random:{seed}:{size}"),
        }
    }
}

impl FromStr for ObjectId {
    type Err = anyhow::Error;

    /// Parses `name:<path>`, `sha256:<hex>` or `random:<seed>:<size>` (size accepts suffixes
    /// such as `64M`). A string without a known prefix is treated as a name.
    fn from_str(text: &str) -> Result<ObjectId> {
        if let Some(name) = text.strip_prefix("name:") {
            return Ok(ObjectId::Name(name.to_string()));
        }
        if let Some(digest) = text.strip_prefix("sha256:") {
            let bytes = hex::decode(digest).context("invalid sha256 hex")?;
            let digest: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("sha256 digest must be 32 bytes"))?;
            return Ok(ObjectId::Sha256(digest));
        }
        if let Some(rest) = text.strip_prefix("random:") {
            let (seed, size) = rest
                .split_once(':')
                .context("expected random:<seed>:<size>")?;
            return Ok(ObjectId::Random {
                seed: seed.parse().context("invalid random seed")?,
                size: parse_size(size)?,
            });
        }
        if text.is_empty() {
            bail!("empty object identifier");
        }
        Ok(ObjectId::Name(text.to_string()))
    }
}

/// Random-access readable object content.
pub trait ObjectSource: Send + Sync {
    fn size(&self) -> u64;
    /// Fills `buf` with the bytes at `offset..offset + buf.len()`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

fn check_range(size: u64, offset: u64, len: usize) -> io::Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= size => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "read beyond end of object",
        )),
    }
}

/// Deterministic pseudo-random byte stream: the ChaCha8 keystream (nonce 0) under the key
/// `SHA-256("raptorq-transport random stream v1" || seed_le)`. Any range can be generated
/// independently, so blocks can be produced and verified in parallel.
#[derive(Clone)]
pub struct RandomObject {
    seed: u64,
    size: u64,
    key: [u8; 32],
}

impl RandomObject {
    pub fn new(seed: u64, size: u64) -> RandomObject {
        let mut hasher = Sha256::new();
        hasher.update(b"raptorq-transport random stream v1");
        hasher.update(seed.to_le_bytes());
        RandomObject {
            seed,
            size,
            key: hasher.finalize().into(),
        }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Generates stream bytes `offset..offset + buf.len()` (ignores the object size).
    pub fn generate(&self, offset: u64, buf: &mut [u8]) {
        let mut rng = ChaCha8Rng::from_seed(self.key);
        rng.set_word_pos(u128::from(offset / 4));
        let skip = (offset % 4) as usize;
        if skip == 0 {
            rng.fill_bytes(buf);
            return;
        }
        let mut word = [0u8; 4];
        rng.fill_bytes(&mut word);
        let head = (4 - skip).min(buf.len());
        buf[..head].copy_from_slice(&word[skip..skip + head]);
        if buf.len() > head {
            rng.fill_bytes(&mut buf[head..]);
        }
    }

    /// Returns `true` if `data` equals the stream bytes at `offset`.
    pub fn verify(&self, offset: u64, data: &[u8]) -> bool {
        const CHUNK: usize = 64 * 1024;
        let mut expected = vec![0u8; CHUNK.min(data.len())];
        let mut position = 0;
        while position < data.len() {
            let len = CHUNK.min(data.len() - position);
            self.generate(offset + position as u64, &mut expected[..len]);
            if expected[..len] != data[position..position + len] {
                return false;
            }
            position += len;
        }
        true
    }
}

impl ObjectSource for RandomObject {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(self.size, offset, buf.len())?;
        self.generate(offset, buf);
        Ok(())
    }
}

/// Object held in memory.
pub struct MemoryObject {
    data: Arc<Vec<u8>>,
}

impl MemoryObject {
    pub fn new(data: Vec<u8>) -> MemoryObject {
        MemoryObject {
            data: Arc::new(data),
        }
    }
}

impl ObjectSource for MemoryObject {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(self.size(), offset, buf.len())?;
        let start = offset as usize;
        buf.copy_from_slice(&self.data[start..start + buf.len()]);
        Ok(())
    }
}

/// Regular file read with positional IO.
pub struct FileObject {
    file: File,
    size: u64,
}

impl FileObject {
    pub fn open(path: &Path) -> io::Result<FileObject> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(FileObject { file, size })
    }
}

impl ObjectSource for FileObject {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(self.size, offset, buf.len())?;
        read_exact_at(&self.file, buf, offset)
    }
}

/// SHA-256 of a whole file.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().into())
}

/// An object resolved by the server.
pub struct ResolvedObject {
    pub source: Arc<dyn ObjectSource>,
    pub sha256: Option<[u8; 32]>,
}

#[derive(Clone)]
struct FileHash {
    size: u64,
    modified: Option<SystemTime>,
    sha256: [u8; 32],
}

type MemoryObjects = HashMap<String, (Arc<MemoryObject>, [u8; 32])>;

/// Resolves [`ObjectId`]s to content on the server.
pub struct ObjectStore {
    root: Option<PathBuf>,
    allow_random: bool,
    max_random_size: u64,
    hash_files: bool,
    memory: RwLock<MemoryObjects>,
    by_hash: RwLock<HashMap<[u8; 32], String>>,
    file_hashes: Mutex<HashMap<PathBuf, FileHash>>,
}

impl ObjectStore {
    /// Creates a store serving files below `root` (if any).
    pub fn new(root: Option<&Path>) -> Result<ObjectStore> {
        let root = match root {
            Some(root) => Some(
                root.canonicalize()
                    .with_context(|| format!("cannot open root directory {}", root.display()))?,
            ),
            None => None,
        };
        Ok(ObjectStore {
            root,
            allow_random: true,
            max_random_size: u64::MAX,
            hash_files: true,
            memory: RwLock::new(HashMap::new()),
            by_hash: RwLock::new(HashMap::new()),
            file_hashes: Mutex::new(HashMap::new()),
        })
    }

    /// Enables or disables `random:` objects and bounds their size.
    pub fn set_random(&mut self, allow: bool, max_size: u64) {
        self.allow_random = allow;
        self.max_random_size = max_size;
    }

    /// Controls whether files are hashed so clients can verify them end to end.
    pub fn set_hash_files(&mut self, hash_files: bool) {
        self.hash_files = hash_files;
    }

    /// Registers an in-memory object under `name`; returns its SHA-256.
    pub fn insert_memory(&self, name: &str, data: Vec<u8>) -> [u8; 32] {
        let sha: [u8; 32] = Sha256::digest(&data).into();
        self.memory
            .write()
            .unwrap()
            .insert(name.to_string(), (Arc::new(MemoryObject::new(data)), sha));
        self.by_hash.write().unwrap().insert(sha, name.to_string());
        sha
    }

    /// Hashes every regular file below the root so they can be requested by SHA-256.
    /// Returns the number of indexed files.
    pub fn index_files(&self) -> Result<usize> {
        let Some(root) = self.root.clone() else {
            return Ok(0);
        };
        let mut count = 0;
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                let file_type = entry.file_type()?;
                let path = entry.path();
                if file_type.is_dir() {
                    pending.push(path);
                } else if file_type.is_file() {
                    let Ok(relative) = path.strip_prefix(&root) else {
                        continue;
                    };
                    let name = relative
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    let metadata = entry.metadata()?;
                    let sha = self.file_sha256(&path, &metadata)?;
                    self.by_hash.write().unwrap().insert(sha, name);
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Resolves an object identifier. May hash files, so call from a blocking context.
    pub fn resolve(&self, id: &ObjectId) -> Result<ResolvedObject, String> {
        match id {
            ObjectId::Name(name) => self.resolve_name(name),
            ObjectId::Sha256(digest) => {
                let name = self
                    .by_hash
                    .read()
                    .unwrap()
                    .get(digest)
                    .cloned()
                    .ok_or_else(|| "no object with this SHA-256".to_string())?;
                let resolved = self.resolve_name(&name)?;
                if resolved.sha256.as_ref() != Some(digest) {
                    return Err("object content changed since it was indexed".into());
                }
                Ok(resolved)
            }
            ObjectId::Random { seed, size } => {
                if !self.allow_random {
                    return Err("random objects are disabled on this server".into());
                }
                if *size > self.max_random_size {
                    return Err(format!(
                        "random object too large (limit {} bytes)",
                        self.max_random_size
                    ));
                }
                Ok(ResolvedObject {
                    source: Arc::new(RandomObject::new(*seed, *size)),
                    sha256: None,
                })
            }
        }
    }

    fn resolve_name(&self, name: &str) -> Result<ResolvedObject, String> {
        if let Some((object, sha)) = self.memory.read().unwrap().get(name) {
            return Ok(ResolvedObject {
                source: object.clone(),
                sha256: Some(*sha),
            });
        }
        let path = self.safe_path(name)?;
        let metadata = std::fs::metadata(&path).map_err(|_| "object not found".to_string())?;
        if !metadata.is_file() {
            return Err("object not found".into());
        }
        let sha256 = if self.hash_files {
            Some(
                self.file_sha256(&path, &metadata)
                    .map_err(|e| format!("cannot read object: {e}"))?,
            )
        } else {
            None
        };
        let source = FileObject::open(&path).map_err(|e| format!("cannot open object: {e}"))?;
        Ok(ResolvedObject {
            source: Arc::new(source),
            sha256,
        })
    }

    /// Maps a request name to a path inside the root, rejecting traversal outside of it.
    fn safe_path(&self, name: &str) -> Result<PathBuf, String> {
        let root = self.root.as_ref().ok_or("object not found")?;
        let relative = name.trim_start_matches('/');
        if relative.is_empty() {
            return Err("object not found".into());
        }
        let mut path = root.clone();
        for part in relative.split('/') {
            if part.is_empty() {
                continue;
            }
            let mut components = Path::new(part).components();
            match (components.next(), components.next()) {
                (Some(Component::Normal(component)), None) => path.push(component),
                _ => return Err("invalid object name".into()),
            }
        }
        let canonical = path
            .canonicalize()
            .map_err(|_| "object not found".to_string())?;
        if !canonical.starts_with(root) {
            return Err("invalid object name".into());
        }
        Ok(canonical)
    }

    fn file_sha256(&self, path: &Path, metadata: &std::fs::Metadata) -> io::Result<[u8; 32]> {
        let modified = metadata.modified().ok();
        if let Some(entry) = self.file_hashes.lock().unwrap().get(path)
            && entry.size == metadata.len()
            && entry.modified == modified
        {
            return Ok(entry.sha256);
        }
        let sha256 = sha256_file(path)?;
        self.file_hashes.lock().unwrap().insert(
            path.to_path_buf(),
            FileHash {
                size: metadata.len(),
                modified,
                sha256,
            },
        );
        Ok(sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_id_parsing() {
        assert_eq!(
            "name:dir/file.bin".parse::<ObjectId>().unwrap(),
            ObjectId::Name("dir/file.bin".into())
        );
        assert_eq!(
            "plain.txt".parse::<ObjectId>().unwrap(),
            ObjectId::Name("plain.txt".into())
        );
        assert_eq!(
            "random:7:64M".parse::<ObjectId>().unwrap(),
            ObjectId::Random {
                seed: 7,
                size: 64 << 20
            }
        );
        let digest = [0xab; 32];
        let text = ObjectId::Sha256(digest).to_string();
        assert_eq!(text.parse::<ObjectId>().unwrap(), ObjectId::Sha256(digest));
        assert!("sha256:abcd".parse::<ObjectId>().is_err());
        assert!("random:x:1".parse::<ObjectId>().is_err());
    }

    #[test]
    fn random_stream_is_random_access() {
        let object = RandomObject::new(1234, 10_000);
        let mut whole = vec![0u8; 10_000];
        object.read_at(0, &mut whole).unwrap();
        for (offset, len) in [
            (0usize, 1usize),
            (1, 3),
            (3, 9),
            (4, 4),
            (5, 1000),
            (8191, 1809),
        ] {
            let mut part = vec![0u8; len];
            object.read_at(offset as u64, &mut part).unwrap();
            assert_eq!(part, whole[offset..offset + len], "offset {offset}");
        }
        assert!(object.verify(100, &whole[100..5000]));
        let mut corrupted = whole.clone();
        corrupted[4321] ^= 1;
        assert!(!object.verify(0, &corrupted));
        assert!(object.read_at(9_999, &mut [0u8; 2]).is_err());

        let other = RandomObject::new(1235, 10_000);
        assert!(!other.verify(0, &whole));
    }

    #[test]
    fn store_resolves_names_hashes_and_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("a.bin"), b"hello world").unwrap();
        let mut store = ObjectStore::new(Some(dir.path())).unwrap();
        store.set_random(true, 1000);
        assert_eq!(store.index_files().unwrap(), 1);

        let resolved = store
            .resolve(&ObjectId::Name("sub/a.bin".into()))
            .ok()
            .unwrap();
        assert_eq!(resolved.source.size(), 11);
        let sha = resolved.sha256.unwrap();
        assert_eq!(sha, <[u8; 32]>::from(Sha256::digest(b"hello world")));
        assert!(store.resolve(&ObjectId::Sha256(sha)).is_ok());

        let memory_sha = store.insert_memory("mem", vec![1, 2, 3]);
        let resolved = store.resolve(&ObjectId::Sha256(memory_sha)).ok().unwrap();
        assert_eq!(resolved.source.size(), 3);

        for bad in [
            "../x",
            "sub/../../x",
            "",
            "/",
            "sub/./a.bin",
            "C:\\x",
            "sub\\..\\a.bin",
        ] {
            assert!(
                store.resolve(&ObjectId::Name(bad.into())).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(store.resolve(&ObjectId::Name("missing".into())).is_err());
        assert!(
            store
                .resolve(&ObjectId::Random {
                    seed: 1,
                    size: 1001
                })
                .is_err()
        );
    }
}
