//! The file a joined network remembers in, inside the home directory.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use concord_common::mesh::StateFile;
use concord_platform::{HomeDir, ReplaceError};

pub(crate) struct HomeFile {
    home: Arc<HomeDir>,
    path: PathBuf,
}

impl HomeFile {
    pub(crate) fn new(home: Arc<HomeDir>, path: impl Into<PathBuf>) -> HomeFile {
        let path = path.into();
        HomeFile { home, path }
    }
}

fn missing_is<T>(result: io::Result<T>, absent: T) -> io::Result<T> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(absent),
        other => other,
    }
}

/// A write that failed after the new file was in place has replaced it, which is what
/// `StateFile::replace` reports; only one that kept the old file is its failure.
fn replaced(written: Result<(), ReplaceError>) -> io::Result<()> {
    match written {
        Ok(()) => Ok(()),
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("a state file was replaced and may not survive a power loss: {err}");
            Ok(())
        }
        Err(ReplaceError::Kept(err)) => Err(err),
    }
}

const LOGIN_PROBE_LIMIT: u64 = 1 << 20;

// vendored ipn/prefs.go: ControlURLOrDefault and IsLoginServerSynonym.
fn control_server(url: &str) -> &str {
    match url {
        "" | "https://login.tailscale.com" => "https://controlplane.tailscale.com",
        other => other,
    }
}

// Mirrors the vendored FileStore and ipn/ipnlocal/profiles.go. An unfamiliar
// format must go through tsnet's normal eager startup and migration.
fn active_profile(bytes: &[u8], node_id: &str, control_url: &str) -> Option<()> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Profile<'a> {
        key: &'a str,
        #[serde(rename = "ControlURL")]
        server: String,
        #[serde(rename = "NodeID")]
        node: &'a str,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Prefs<'a> {
        logged_out: bool,
        #[serde(rename = "ControlURL")]
        server: String,
        #[serde(borrow)]
        config: Identity<'a>,
    }

    #[derive(serde::Deserialize)]
    struct Identity<'a> {
        #[serde(rename = "NodeID")]
        node: &'a str,
        #[serde(rename = "PrivateNodeKey")]
        key: &'a str,
    }

    let state: HashMap<&str, &str> = serde_json::from_slice(bytes).ok()?;
    let decode = |name: &str| STANDARD.decode(state.get(name)?).ok();
    let current = String::from_utf8(decode("_current-profile")?).ok()?;
    let profiles = decode("_profiles")?;
    let known: HashMap<&str, Profile<'_>> = serde_json::from_slice(&profiles).ok()?;
    let profile = known.get(current.strip_prefix("profile-")?)?;
    let server = control_server(control_url);
    if profile.key != current
        || control_server(&profile.server) != server
        || profile.node.is_empty()
        || profile.node != node_id
        || state.get("_machinekey")?.is_empty()
    {
        return None;
    }
    let prefs = decode(&current)?;
    let active: Prefs<'_> = serde_json::from_slice(&prefs).ok()?;
    (!active.logged_out
        && control_server(&active.server) == server
        && active.config.node == profile.node
        && !active.config.key.is_empty())
    .then_some(())
}

impl StateFile for HomeFile {
    fn has_saved_login(&self, node_id: &str, control_url: &str) -> bool {
        let state = self.path.with_file_name("tailscaled.state");
        self.home
            .read_bounded(state, LOGIN_PROBE_LIMIT)
            .is_ok_and(|bytes| active_profile(&bytes, node_id, control_url).is_some())
    }

    fn read(&self) -> io::Result<Option<Vec<u8>>> {
        missing_is(self.home.read(&self.path).map(Some), None)
    }

    fn replace(&self, content: &[u8]) -> io::Result<()> {
        replaced(self.home.replace_private(&self.path, content))
    }

    fn remove(&self) -> io::Result<()> {
        missing_is(self.home.remove_file(&self.path), ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_in(dir: &tempfile::TempDir) -> HomeFile {
        HomeFile::new(Arc::new(HomeDir::new(dir.path())), "net/state.json")
    }

    fn names(dir: &tempfile::TempDir) -> Vec<String> {
        let entries = std::fs::read_dir(dir.path().join("net")).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_file_is_absent_until_written_and_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let file = file_in(&dir);
        assert_eq!(file.read().unwrap(), None);
        file.remove().unwrap();

        file.replace(b"first, and longer").unwrap();
        file.replace(b"second").unwrap();
        assert_eq!(file.read().unwrap().as_deref(), Some(&b"second"[..]));
        assert_eq!(names(&dir), ["state.json"]);

        file.remove().unwrap();
        assert_eq!(file.read().unwrap(), None);
    }

    #[test]
    fn a_saved_login_needs_an_active_tsnet_profile_beside_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let file = file_in(&dir);
        file.replace(b"[]").unwrap();
        let state = dir.path().join("net/tailscaled.state");
        assert!(!file.has_saved_login("peer", ""));
        std::fs::write(&state, b"").unwrap();
        assert!(!file.has_saved_login("peer", ""));
        let encode =
            |value: serde_json::Value| STANDARD.encode(value.to_string().replace('&', r"\u0026"));
        let custom = "https://headscale.example/r&d";
        for (profile, server, requested) in [
            (
                "https://login.tailscale.com",
                "https://controlplane.tailscale.com",
                "",
            ),
            (custom, custom, custom),
        ] {
            let mut store = serde_json::json!({
                "_machinekey": STANDARD.encode("machine"),
                "_current-profile": STANDARD.encode("profile-abcd"),
            });
            store["_profiles"] = encode(serde_json::json!({
                "abcd": {"Key":"profile-abcd","NodeID":"peer","ControlURL":profile}
            }))
            .into();
            std::fs::write(&state, store.to_string()).unwrap();
            assert!(!file.has_saved_login("peer", requested));
            for logged_out in [false, true] {
                store["profile-abcd"] = encode(serde_json::json!({
                    "LoggedOut": logged_out,
                    "ControlURL": server,
                    "Config": {"NodeID":"peer", "PrivateNodeKey":"present"}
                }))
                .into();
                std::fs::write(&state, store.to_string()).unwrap();
                assert_eq!(file.has_saved_login("peer", requested), !logged_out);
                assert!(!file.has_saved_login("other", requested));
                assert!(!file.has_saved_login("peer", "https://other.example"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_write_that_fails_before_the_rename_leaves_the_old_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let file = file_in(&dir);
        file.replace(b"old").unwrap();
        let parent = dir.path().join("net");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
        let refused = [file.replace(b"new"), file.replace(b"old")];
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(refused.iter().all(Result::is_err), "{refused:?}");
        assert_eq!(file.read().unwrap().as_deref(), Some(&b"old"[..]));
        assert_eq!(names(&dir), ["state.json"]);
    }

    #[test]
    fn a_failure_after_the_rename_counts_as_written_and_one_before_it_does_not() {
        let failed = || io::Error::other("failed");
        assert!(replaced(Err(ReplaceError::Unsynced(failed()))).is_ok());
        assert!(replaced(Err(ReplaceError::Kept(failed()))).is_err());
    }
}
