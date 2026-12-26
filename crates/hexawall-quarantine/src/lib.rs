//! Moves detected files to a place where they cannot run, and back.
//!
//! The original is only removed once an intact copy and its record are on disk.
//! An interruption at any point therefore leaves the original, the copy, or both.

mod blob;
mod record;

use std::cmp::Reverse;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use hexawall_core::{Detection, FileReport, Verdict, WirePath};
use hexawall_platform::{HeldFile, is_system_path};

pub use record::{Item, ItemId};
use record::{Record, to_hex};

/// Contents the user restored, as a list of hashes.
const ALLOWED: &str = "allowed.json";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the file changed after the scan")]
    Changed,
    #[error("the file no longer exists")]
    Gone,
    #[error("this account may not move the file")]
    Denied,
    #[error("the file belongs to the operating system")]
    Protected,
    #[error("a file with that name already exists")]
    Exists,
    #[error("the folder no longer exists")]
    NoFolder,
    #[error("the quarantined copy is damaged")]
    Damaged,
    #[error("no such item in quarantine")]
    Unknown,
    #[error("the disk is full")]
    Full,
    #[error(transparent)]
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => Self::Denied,
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::Full,
            _ => Self::Io(e),
        }
    }
}

/// What a scan reported about one file.
#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub sha256: Option<String>,
    pub verdict: Verdict,
    pub detections: Vec<Detection>,
}

impl Finding {
    pub fn new(path: &Path, report: &FileReport) -> Self {
        Self {
            path: path.to_owned(),
            sha256: report.sha256.clone(),
            verdict: report.verdict(),
            detections: report.detections.clone(),
        }
    }
}

pub struct Listing {
    /// Newest first.
    pub items: Vec<Item>,
    /// Records that could not be read.
    pub damaged: usize,
}

pub struct Vault {
    folder: PathBuf,
}

impl Vault {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// The vault of the current user, shared by the app and the command line.
    pub fn of_user() -> Result<Self, Error> {
        let data = hexawall_platform::data_folder()
            .ok_or_else(|| Error::Io(io::Error::other("this account has no data folder")))?;
        Ok(Self::new(data.join("quarantine")))
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// The user restored a file with this content, so it is not taken away again
    /// unless they ask for it.
    pub fn is_allowed(&self, sha256: &str) -> bool {
        self.allowed().iter().any(|known| known == sha256)
    }

    pub fn quarantine(&self, finding: &Finding) -> Result<Item, Error> {
        let path = without_folder_links(&finding.path)?;
        if is_system_path(&path) {
            return Err(Error::Protected);
        }
        let _lock = self.lock()?;
        self.remove_leftovers()?;

        let held = HeldFile::open(&path).map_err(from_original)?;
        let before = held.file().metadata()?;
        let record = Record::new(&path, &before, finding)?;
        let copy = Unfinished(self, record.item.id);

        let mut blob = create_private(&self.blob_path(record.item.id))?;
        let hash = blob::seal(held.file(), &mut blob, &record.key()?)?;
        if finding.sha256.as_deref() != Some(&to_hex(&hash)) {
            return Err(Error::Changed);
        }
        blob.sync_all()?;
        drop(blob);
        self.verify(&record)?;

        self.write_record(&record)?;
        let after = held.file().metadata()?;
        if (before.len(), before.modified()?) != (after.len(), after.modified()?) {
            return Err(Error::Changed);
        }
        held.remove().map_err(from_original)?;
        copy.keep();
        // The file is locked away already, so a failure here changes nothing for it.
        let _ = self.set_allowed(&record.item.sha256, false);
        Ok(record.item)
    }

    pub fn list(&self) -> Result<Listing, Error> {
        let mut listing = Listing {
            items: Vec::new(),
            damaged: 0,
        };
        for id in self.ids("json")? {
            match self.read_record(id) {
                Ok(record) => listing.items.push(record.item),
                // Restored or deleted by another program just now.
                Err(Error::Unknown) => {}
                Err(_) => listing.damaged += 1,
            }
        }
        listing
            .items
            .sort_by_key(|item| Reverse((item.quarantined_at, item.id)));
        Ok(listing)
    }

    /// Puts the file back where it was, or into `folder`. Never replaces a file.
    pub fn restore(&self, id: ItemId, folder: Option<&Path>) -> Result<PathBuf, Error> {
        let _lock = self.lock()?;
        let record = self.read_record(id)?;
        let original = record.item.path.to_path_buf().ok_or(Error::Damaged)?;
        let target = match folder {
            Some(folder) => folder.join(original.file_name().ok_or(Error::Damaged)?),
            None => original,
        };
        if !target.parent().is_some_and(Path::is_dir) {
            return Err(Error::NoFolder);
        }
        self.verify(&record)?;

        let mut output = create_private(&target)?;
        // Known before the content is there, so real-time protection never takes it back.
        if let Err(e) = self.set_allowed(&record.item.sha256, true) {
            drop(output);
            let _ = fs::remove_file(&target);
            return Err(e);
        }
        let written = File::open(self.blob_path(id))
            .map_err(Error::from)
            .and_then(|blob| blob::unseal(blob, &mut output, &record.key()?))
            .and_then(|_| {
                // Writing the mark changes the date, so the attributes come after it.
                mark_as_downloaded(&target);
                Ok(record.apply_attributes(&output)?)
            })
            .and_then(|()| Ok(output.sync_all()?));
        drop(output);
        if let Err(e) = written {
            let _ = fs::remove_file(&target);
            return Err(e);
        }
        self.discard(id)?;
        Ok(target)
    }

    pub fn delete(&self, id: ItemId) -> Result<(), Error> {
        let _lock = self.lock()?;
        self.discard(id)
    }

    fn allowed(&self) -> Vec<String> {
        fs::read(self.folder.join(ALLOWED))
            .ok()
            .and_then(|text| serde_json::from_slice(&text).ok())
            .unwrap_or_default()
    }

    fn set_allowed(&self, sha256: &str, allow: bool) -> Result<(), Error> {
        let mut list = self.allowed();
        if list.iter().any(|known| known == sha256) == allow {
            return Ok(());
        }
        if allow {
            list.push(sha256.to_owned());
        } else {
            list.retain(|known| known != sha256);
        }
        let path = self.folder.join(ALLOWED);
        let temporary = path.with_extension("new");
        fs::write(
            &temporary,
            serde_json::to_vec(&list).map_err(io::Error::from)?,
        )?;
        Ok(fs::rename(&temporary, &path)?)
    }

    /// The record goes first: a copy without a record is cleaned up later.
    fn discard(&self, id: ItemId) -> Result<(), Error> {
        match fs::remove_file(self.record_path(id)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::Unknown),
            result => result?,
        }
        match fs::remove_file(self.blob_path(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn blob_path(&self, id: ItemId) -> PathBuf {
        self.folder.join(format!("{id}.blob"))
    }

    fn record_path(&self, id: ItemId) -> PathBuf {
        self.folder.join(format!("{id}.json"))
    }

    fn read_record(&self, id: ItemId) -> Result<Record, Error> {
        let text = fs::read(self.record_path(id)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Unknown,
            _ => e.into(),
        })?;
        let record: Record = serde_json::from_slice(&text).map_err(|_| Error::Damaged)?;
        if record.format != record::FORMAT || record.item.id != id {
            return Err(Error::Damaged);
        }
        Ok(record)
    }

    fn write_record(&self, record: &Record) -> Result<(), Error> {
        let path = self.record_path(record.item.id);
        let temporary = path.with_extension("tmp");
        let file = create_private(&temporary)?;
        serde_json::to_writer_pretty(&file, record).map_err(io::Error::from)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        sync_folder(&self.folder)?;
        Ok(())
    }

    fn verify(&self, record: &Record) -> Result<(), Error> {
        let blob = File::open(self.blob_path(record.item.id)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Damaged,
            _ => e.into(),
        })?;
        let hash = blob::unseal(blob, io::sink(), &record.key()?)?;
        if to_hex(&hash) == record.item.sha256 {
            Ok(())
        } else {
            Err(Error::Damaged)
        }
    }

    /// Only one program changes the vault at a time.
    fn lock(&self) -> Result<File, Error> {
        create_private_folder(&self.folder)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.folder.join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// Removes copies whose quarantine was interrupted; their originals still exist.
    fn remove_leftovers(&self) -> Result<(), Error> {
        for id in self.ids("tmp")? {
            fs::remove_file(self.record_path(id).with_extension("tmp"))?;
        }
        for id in self.ids("blob")? {
            if !self.record_path(id).try_exists()? {
                fs::remove_file(self.blob_path(id))?;
            }
        }
        Ok(())
    }

    fn ids(&self, extension: &str) -> Result<Vec<ItemId>, Error> {
        let entries = match fs::read_dir(&self.folder) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            let id = name
                .to_str()
                .and_then(|name| name.strip_suffix(extension)?.strip_suffix('.'))
                .and_then(|id| id.parse::<ItemId>().ok());
            ids.extend(id);
        }
        Ok(ids)
    }
}

/// Withdraws a copy unless the original is gone.
struct Unfinished<'a>(&'a Vault, ItemId);

impl Unfinished<'_> {
    fn keep(self) {
        std::mem::forget(self);
    }
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        let record = self.0.record_path(self.1);
        let _ = fs::remove_file(record.with_extension("tmp"));
        let _ = fs::remove_file(record);
        let _ = fs::remove_file(self.0.blob_path(self.1));
    }
}

/// Resolves links in the folders but not in the file itself.
fn without_folder_links(path: &Path) -> Result<PathBuf, Error> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Changed);
    };
    Ok(parent.canonicalize().map_err(from_original)?.join(name))
}

fn from_original(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Error::Gone,
        // A link, folder, or other file has taken its place.
        io::ErrorKind::InvalidInput => Error::Changed,
        _ => e.into(),
    }
}

/// Fails if anything, including a link, already has this name.
fn create_private(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => Error::Exists,
        _ => e.into(),
    })
}

fn create_private_folder(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

#[cfg(unix)]
fn sync_folder(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(windows)]
fn sync_folder(_: &Path) -> io::Result<()> {
    Ok(())
}

/// Keeps the Windows warning for files from the internet, which the copy lost.
#[cfg(windows)]
fn mark_as_downloaded(path: &Path) {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let _ = fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(unix)]
fn mark_as_downloaded(_: &Path) {}

/// Used by `Item`, so that callers do not need to know how paths are stored.
impl Item {
    pub fn original_path(&self) -> Option<PathBuf> {
        WirePath::to_path_buf(&self.path)
    }
}
