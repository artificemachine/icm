//! File-mode tests for the SQLite store: the database directory is 0700 and
//! the database, its `-wal` and `-shm` sidecars and its backups are 0600.
#![cfg(unix)]

use super::*;
use std::os::unix::fs::PermissionsExt;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn sidecar(db: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

#[test]
fn new_store_dir_is_0700_and_db_is_0600() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("icm-data");
    let db = dir.join("memories.db");
    let _store = SqliteStore::new(&db).unwrap();
    assert_eq!(mode(&dir), 0o700, "db directory mode");
    assert_eq!(mode(&db), 0o600, "db file mode");
}

#[test]
fn open_repairs_world_readable_db() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("icm-data");
    let db = dir.join("memories.db");
    drop(SqliteStore::new(&db).unwrap());
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _store = SqliteStore::new(&db).unwrap();
    assert_eq!(mode(&db), 0o600, "db file mode after reopen");
}

#[test]
fn open_leaves_an_existing_parent_dir_mode_alone() {
    // A custom DB path may sit in a shared directory (a project dir, /tmp):
    // only directories the store creates itself are made private.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("shared");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let db = dir.join("memories.db");
    let _store = SqliteStore::new(&db).unwrap();
    assert_eq!(mode(&dir), 0o755, "existing parent dir mode");
    assert_eq!(mode(&db), 0o600, "db file mode");
}

#[test]
fn wal_and_shm_files_are_0600() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("icm-data").join("memories.db");
    let store = SqliteStore::new(&db).unwrap();
    store
        .store(make_memory("project:perm", "wal sidecar fixture"))
        .unwrap();
    for suffix in ["-wal", "-shm"] {
        let path = sidecar(&db, suffix);
        assert!(path.exists(), "{} should exist while open", path.display());
        assert_eq!(mode(&path), 0o600, "{suffix} mode");
    }
}

#[test]
fn read_only_parent_makes_open_fail_loudly() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("locked");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
    let db = parent.join("icm-data").join("memories.db");
    let result = SqliteStore::new(&db);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let err = match result {
        Ok(_) => panic!("open under a read-only parent must fail"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("cannot create db directory"),
        "unexpected error: {err}"
    );
}

#[test]
fn backup_copy_is_0600() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("icm-data").join("memories.db");
    let store = SqliteStore::new(&db).unwrap();
    store
        .store(make_memory("project:perm", "backup fixture"))
        .unwrap();
    let backup = tmp.path().join("backups").join("memories.db.backup-test");
    store.backup_to(&backup).unwrap();
    assert_eq!(mode(&backup), 0o600, "backup file mode");
}
