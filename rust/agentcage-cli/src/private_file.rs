//! Writing a file the operator named, readable by the operator alone.
//!
//! `cage backup` and `cage har -o` write where the operator points them,
//! which by default is the current directory and is often `/tmp` or a
//! shared project directory. What they write is sensitive: a backup
//! holds `capture.jsonl` (request and response bodies, cookies), volume
//! contents and, with `--include-secrets`, plaintext secrets; a HAR
//! export is the capture log in another shape. `fs::File::create` and
//! `fs::write` leave such a file at `0666 & ~umask`, which is 0644
//! under the usual umask: readable by every local user.
//!
//! [`write`](crate::private_file::write) is the replacement, and makes three promises:
//!
//! 1. **The file is 0600 whatever the umask.** The temp file is opened
//!    with mode 0600 and then `fchmod`ed, because the open mode is
//!    masked by the umask (a umask can only narrow it, but the exact
//!    mode is the contract) and `fchmod` is not. Both happen before a
//!    byte of content is written.
//! 2. **An existing destination is replaced, not written into.** The
//!    content goes to a new file in the same directory, opened
//!    `O_CREAT|O_EXCL`, which is then renamed over the destination. An
//!    existing file with a wider mode therefore ends up 0600, and a
//!    failed write leaves the old file as it was instead of truncated.
//! 3. **A symbolic link at the destination is refused.** Following it
//!    would write the archive wherever another user pointed it: over a
//!    file of the operator's, or into a FIFO they are reading. The
//!    rename would not follow a link planted after the check either; it
//!    replaces the link itself.
//!
//! One exception to 2: a destination that already exists and is neither
//! a regular file nor a link (a FIFO the operator made to pipe a backup
//! into an encryption tool, `/dev/null`) is written in place, since
//! renaming over it would destroy what the operator pointed at. Its
//! mode is the operator's own business and is left alone.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// The mode of everything [`write()`] creates.
pub const PRIVATE_MODE: u32 = 0o600;

/// How many temp names are tried before giving up. A colliding name is
/// never unlinked (it may be another writer's in-flight file), so the
/// only way past one is a different name.
const TEMP_ATTEMPTS: u32 = 8;

/// Write the output of `content` to `dest` as a 0600 file. See the module
/// docs for the guarantees.
///
/// `content` receives the open file and is expected to write the whole
/// content; the file is flushed to disk and renamed into place after it
/// returns `Ok`. The parent directory must exist.
///
/// # Errors
///
/// [`io::Error`] when `dest` is a symbolic link or a directory, when no
/// temp file could be created next to it, or when `content`, the sync or
/// the rename fails. On failure the temp file is removed and `dest` is
/// untouched.
pub fn write_with(
    dest: &Path,
    content: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            let kind = meta.file_type();
            if kind.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to write through a symbolic link; \
                     remove it or name the file it points at",
                ));
            }
            if kind.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "is a directory",
                ));
            }
            if !kind.is_file() {
                return write_in_place(dest, content);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let (temp, mut file) = create_temp(dest)?;
    let written = (|| {
        // `fchmod`, on the handle and before any content: the mode
        // passed to `open` went through the umask, this does not.
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_MODE))?;
        content(&mut file)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(&temp, dest)
    })();
    if written.is_err() {
        // This call's own temp, created `O_EXCL` above; nothing else is
        // ever unlinked.
        let _ = fs::remove_file(&temp);
    }
    written
}

/// [`write_with`] for content already in memory.
///
/// # Errors
///
/// As [`write_with`].
pub fn write(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(dest, |file| file.write_all(bytes))
}

/// Open a new file next to `dest`, exclusively.
///
/// Same directory so the rename is atomic and never crosses a
/// filesystem; `create_new` (`O_CREAT|O_EXCL`) so a link planted at the
/// predictable temp name is an error rather than a write through it.
fn create_temp(dest: &Path) -> io::Result<(PathBuf, File)> {
    let name = dest.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no file name")
    })?;
    for attempt in 0..TEMP_ATTEMPTS {
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        if attempt == 0 {
            temp_name.push(format!(".{}.tmp", std::process::id()));
        } else {
            temp_name.push(format!(".{}.{attempt}.tmp", std::process::id()));
        }
        let temp = dest.with_file_name(temp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_MODE)
            .open(&temp)
        {
            Ok(file) => return Ok((temp, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a temporary file next to the destination",
    ))
}

/// Write into an existing FIFO or device node.
///
/// `O_NOFOLLOW` because the type was read with `lstat` a moment ago and
/// a link swapped in since must not be followed; the type is then read
/// again from the handle, so a regular file swapped in is not written
/// with whatever mode it has.
fn write_in_place(
    dest: &Path,
    content: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(dest)?;
    if file.metadata()?.file_type().is_file() {
        return Err(io::Error::other(
            "destination changed while it was being opened",
        ));
    }
    content(&mut file)?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    /// A scratch directory under `$TMPDIR`, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "agentcage-private-file-{tag}-{}-{nanos:x}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_new_file_is_0600() {
        let dir = Scratch::new("new");
        let dest = dir.join("out.tar.gz");
        write(&dest, b"payload").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"payload");
        assert_eq!(mode(&dest), 0o600);
        // No temp file is left behind.
        assert_eq!(names(&dir.0), ["out.tar.gz"]);
    }

    /// The overwrite `File::create` did is kept, but the file that
    /// results is a new 0600 one rather than the old inode truncated
    /// with its old mode.
    #[test]
    fn an_existing_wider_file_is_replaced_by_a_0600_one() {
        let dir = Scratch::new("tighten");
        let dest = dir.join("out.tar.gz");
        fs::write(&dest, b"old").unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o644)).unwrap();
        write(&dest, b"new").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(mode(&dest), 0o600);
    }

    /// The attack: another user plants `out.tar.gz -> victim` where the
    /// backup is about to be written. `File::create` followed it.
    #[test]
    fn a_symlinked_destination_is_refused_and_not_written_through() {
        let dir = Scratch::new("symlink");
        let victim = dir.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let dest = dir.join("out.tar.gz");
        std::os::unix::fs::symlink(&victim, &dest).unwrap();

        let error = write(&dest, b"secret").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(mode(&victim), 0o644);
        assert!(
            fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(names(&dir.0), ["out.tar.gz", "victim"]);
    }

    /// A dangling link is the same attack aimed at a file that does not
    /// exist yet: `File::create` would have created the target.
    #[test]
    fn a_dangling_symlinked_destination_creates_nothing() {
        let dir = Scratch::new("dangling");
        let dest = dir.join("out.tar.gz");
        std::os::unix::fs::symlink(dir.join("planted"), &dest).unwrap();
        write(&dest, b"secret").unwrap_err();
        assert!(!dir.join("planted").exists());
    }

    /// A failure part-way leaves the previous file whole and no temp.
    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_temp() {
        let dir = Scratch::new("failed");
        let dest = dir.join("out.tar.gz");
        fs::write(&dest, b"old").unwrap();
        let error = write_with(&dest, |file| {
            file.write_all(b"half")?;
            Err(io::Error::other("disk full"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "disk full");
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(names(&dir.0), ["out.tar.gz"]);
    }

    /// A file already sitting at the temp name is somebody else's: it
    /// is neither written through nor removed, and the next name is
    /// used.
    #[test]
    fn a_colliding_temp_name_is_left_alone() {
        let dir = Scratch::new("collide");
        let dest = dir.join("out.tar.gz");
        let squatter = dir.join(&format!(".out.tar.gz.{}.tmp", std::process::id()));
        fs::write(&squatter, b"theirs").unwrap();
        write(&dest, b"payload").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"payload");
        assert_eq!(fs::read(&squatter).unwrap(), b"theirs");
    }

    /// A FIFO the operator made is written into, not renamed over.
    #[test]
    fn an_existing_fifo_is_written_in_place() {
        let dir = Scratch::new("fifo");
        let dest = dir.join("pipe");
        nix::unistd::mkfifo(&dest, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let reader = {
            let dest = dest.clone();
            std::thread::spawn(move || fs::read(dest).unwrap())
        };
        write(&dest, b"payload").unwrap();
        assert_eq!(reader.join().unwrap(), b"payload");
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_fifo());
    }

    /// The name of the child half of [`the_mode_does_not_depend_on_the_umask`].
    const UMASK_CHILD_DIR: &str = "AGENTCAGE_PRIVATE_FILE_UMASK_CHILD_DIR";

    /// Run under a chosen umask by the test below, in a process of its
    /// own: the umask is process-wide and the test harness is
    /// multi-threaded, so changing it here would leak into every other
    /// test that creates a file.
    #[test]
    #[ignore = "the child half of the_mode_does_not_depend_on_the_umask"]
    fn umask_child() {
        let Some(dir) = std::env::var_os(UMASK_CHILD_DIR) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let fresh = dir.join("fresh");
        write(&fresh, b"payload").unwrap();
        assert_eq!(mode(&fresh), 0o600);

        let existing = dir.join("existing");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o666)).unwrap();
        write(&existing, b"new").unwrap();
        assert_eq!(mode(&existing), 0o600);
    }

    /// 022 is the usual umask and the one the finding is about; 000 is
    /// the widest; 077 and 0277 check the mode is not *narrower* than
    /// 0600 either, since the contract is an exact mode.
    #[test]
    fn the_mode_does_not_depend_on_the_umask() {
        for umask in ["000", "022", "077", "0277"] {
            let dir = Scratch::new(&format!("umask-{umask}"));
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(r#"umask "$1" && shift && exec "$@""#)
                .arg("sh")
                .arg(umask)
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "private_file::tests::umask_child",
                    "--ignored",
                    "--test-threads=1",
                ])
                .env(UMASK_CHILD_DIR, &dir.0)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "umask {umask}: child failed");
            // The child really ran: an `--exact` filter that matched
            // nothing would also exit 0.
            assert_eq!(mode(&dir.join("fresh")), 0o600, "umask {umask}");
            assert_eq!(mode(&dir.join("existing")), 0o600, "umask {umask}");
        }
    }
}
