//! `folder_watch::watch_folders` over the real file system watcher of this OS (FSEvents, inotify,
//! ReadDirectoryChangesW). Nothing above the managed root is watched. The waits are channel receives with a timeout;
//! the number of calls is never asserted (FSEvents and Windows coalesce or split events).

use macvpn_app_core::folder_watch::{FolderWatch, watch_folders};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// How long a change may take to arrive (FSEvents latency included). Generous: a busy machine delivers FSEvents
/// late, and a passing test only waits until the event is there.
const ARRIVES: Duration = Duration::from_secs(15);
/// How long the watch must stay quiet when nothing relevant changed.
const QUIET: Duration = Duration::from_secs(2);

/// A fresh, empty directory, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let dir = std::env::temp_dir().join(format!("macvpn-folder-watch-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        TempDir(dir)
    }

    /// `<dir>/Managed`, created.
    fn root(&self) -> PathBuf {
        let root = self.0.join("Managed");
        fs::create_dir(&root).unwrap();
        root
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn watch(root: &Path, sub_folders: &[&str]) -> (FolderWatch, Receiver<()>) {
    let (tx, rx) = channel();
    let watch = watch_folders(
        root.to_path_buf(),
        sub_folders.iter().map(PathBuf::from).collect(),
        Box::new(move || {
            let _ = tx.send(());
        }),
    )
    .expect("the watch starts");
    (watch, rx)
}

fn fired(rx: &Receiver<()>) -> bool {
    rx.recv_timeout(ARRIVES).is_ok()
}

/// Waits (at most [`ARRIVES`]) until the watch has ended, taking the calls that come meanwhile.
fn ended(watch: &FolderWatch, rx: &Receiver<()>) -> bool {
    let deadline = Instant::now() + ARRIVES;
    while watch.is_active() {
        if Instant::now() >= deadline {
            return false;
        }
        let _ = rx.recv_timeout(Duration::from_millis(100));
    }
    true
}

/// Waits until no call came for `QUIET`; true if there was none at all.
fn quiet(rx: &Receiver<()>) -> bool {
    let mut none = true;
    loop {
        match rx.recv_timeout(QUIET) {
            Ok(()) => none = false,
            Err(RecvTimeoutError::Timeout) => return none,
            Err(RecvTimeoutError::Disconnected) => return none,
        }
    }
}

/// FSEvents may deliver a change made just before the stream started (the system writes its event log with a
/// delay): the setup's own changes are let through before a test asserts silence.
fn settle(rx: &Receiver<()>) {
    quiet(rx);
}

#[test]
fn a_file_written_in_the_root_fires() {
    let dir = TempDir::new();
    let root = dir.root();
    let (watch, rx) = watch(&root, &[]);
    assert!(watch.is_active());
    fs::write(root.join("office.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx));
}

#[test]
fn a_missing_sub_folder_is_taken_over_when_it_appears() {
    let dir = TempDir::new();
    let root = dir.root();
    let user = root.join("alice");
    let (_watch, rx) = watch(&root, &["alice"]);
    fs::create_dir(&user).unwrap();
    fs::write(user.join("home.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx), "the folder's creation or its file");
    quiet(&rx);
    // Now watched itself: a change inside it fires.
    fs::write(user.join("second.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx), "a file in the folder that appeared");
}

#[test]
fn a_missing_sub_folder_deeper_than_one_level_is_followed_down() {
    let dir = TempDir::new();
    let root = dir.root();
    let target = root.join("a").join("b");
    let (_watch, rx) = watch(&root, &["a/b"]);
    fs::create_dir(root.join("a")).unwrap();
    assert!(fired(&rx), "the path towards the missing folder");
    quiet(&rx);
    fs::create_dir(&target).unwrap();
    assert!(fired(&rx), "the folder itself");
    quiet(&rx);
    fs::write(target.join("office.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx), "a file in it");
}

#[test]
fn a_deleted_sub_folder_falls_back_to_the_root_and_comes_back() {
    let dir = TempDir::new();
    let root = dir.root();
    let user = root.join("alice");
    fs::create_dir(&user).unwrap();
    let (_watch, rx) = watch(&root, &["alice"]);
    fs::remove_dir(&user).unwrap();
    assert!(fired(&rx), "the deletion");
    quiet(&rx);
    fs::create_dir(&user).unwrap();
    assert!(fired(&rx), "the folder again");
    quiet(&rx);
    fs::write(user.join("office.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx), "a file in the folder that came back");
}

#[test]
fn a_missing_root_watches_nothing() {
    let dir = TempDir::new();
    let root = dir.0.join("Managed");
    let (watch, rx) = watch(&root, &["alice"]);
    assert!(!watch.is_active(), "no thread, no system watch");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("alice")).unwrap();
    fs::write(root.join("office.ovpn"), b"client\n").unwrap();
    assert!(quiet(&rx), "its parent was watched");
}

#[test]
fn a_deleted_root_ends_the_watch() {
    let dir = TempDir::new();
    let root = dir.root();
    fs::create_dir(root.join("alice")).unwrap();
    let (watch, rx) = watch(&root, &["alice"]);
    settle(&rx);
    fs::remove_dir_all(&root).unwrap();
    assert!(fired(&rx), "the deletion");
    assert!(ended(&watch, &rx), "the watch ends after the root's deletion");
    quiet(&rx);
    // Its parent is not watched: the root coming back is left to the next sync.
    fs::create_dir(&root).unwrap();
    fs::write(root.join("office.ovpn"), b"client\n").unwrap();
    assert!(quiet(&rx), "the parent was watched after the deletion");
}

/// Windows: a deleted folder stays visible (delete-pending) until its last handle closes, and `Path::is_dir` still
/// finds it in its parent's listing. The root's watch ends with the deletion all the same, and the watch with it.
#[cfg(windows)]
#[test]
fn a_root_that_stays_delete_pending_ends_the_watch() {
    let dir = TempDir::new();
    let root = dir.root();
    let (watch, rx) = watch(&root, &[]);
    settle(&rx);
    let pending = delete_pending(&root);
    assert!(fired(&rx), "the deletion");
    assert!(ended(&watch, &rx), "the watch ends although the root is still delete-pending");
    drop(pending);
}

/// Marks `dir` for deletion with the legacy disposition (not POSIX: the name stays until the last handle closes)
/// and keeps the handle: the folder is delete-pending until the returned file is dropped.
#[cfg(windows)]
#[allow(unsafe_code)] // One SetFileInformationByHandle call (std has no legacy delete disposition); test code only.
fn delete_pending(dir: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileDispositionInfo, SetFileInformationByHandle,
    };
    let file = fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .unwrap();
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `file` is an open handle with DELETE access; `info` is a FILE_DISPOSITION_INFO of the size given.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    file
}

#[test]
fn unrelated_folders_do_not_fire() {
    let dir = TempDir::new();
    let root = dir.root();
    let other_user = root.join("bob");
    let sibling = dir.0.join("sibling");
    fs::create_dir(&other_user).unwrap();
    fs::create_dir(&sibling).unwrap();
    // `alice` is missing: the root is watched for it, but another user's folder may not fire.
    let (_watch, rx) = watch(&root, &["alice"]);
    settle(&rx);
    fs::write(other_user.join("other.ovpn"), b"client\n").unwrap();
    fs::write(sibling.join("other.ovpn"), b"client\n").unwrap();
    fs::write(dir.0.join("unrelated.txt"), b"x").unwrap();
    assert!(quiet(&rx), "another user's folder, the root's sibling or its parent fired");
    // The watch was live all along.
    fs::write(root.join("office.ovpn"), b"client\n").unwrap();
    assert!(fired(&rx));
}

#[test]
fn dropping_the_watch_stops_it() {
    let dir = TempDir::new();
    let root = dir.root();
    let (watch, rx) = watch(&root, &[]);
    drop(watch);
    fs::write(root.join("office.ovpn"), b"client\n").unwrap();
    assert!(quiet(&rx), "a call after the drop");
}

#[test]
fn reading_the_files_does_not_fire() {
    // The managed sync reads every file after a change: that must not trigger the next sync.
    let dir = TempDir::new();
    let root = dir.root();
    let file = root.join("office.ovpn");
    fs::write(&file, b"client\n").unwrap();
    let (_watch, rx) = watch(&root, &[]);
    settle(&rx);
    let _ = fs::read(&file).unwrap();
    let _ = fs::read_dir(&root).unwrap().count();
    assert!(quiet(&rx), "a read fired");
}
