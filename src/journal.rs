//! The durable, crash-safe upgrade journal and the file cleanup it drives.
//!
//! The journal is written before anything on disk moves, so a crash between the
//! write and the promotion still leaves the next boot a record of what was
//! attempted and which backups exist. Its schema is frozen: additive fields are
//! `#[serde(default)]` so a journal written by one version stays readable by
//! another, in both directions.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::fault::{HelperFault, NotFoundFault, RepositoryFault, ValidationFault};
use crate::manifest::Tolerant;
use crate::phases::UpgradePhase;
use crate::{Error, Result};

/// Crash-safe handoff between applying an upgrade and validating the next boot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationUpgradeJournal {
    pub schema: String,
    pub run_id: String,
    pub expected_version: String,
    pub expected_tag: String,
    pub executable_path: PathBuf,
    pub backup_path: PathBuf,
    #[serde(default)]
    pub backup_paths: Vec<PathBuf>,
    /// A phase this build does not know is kept as the word it read, and is
    /// written back unchanged.
    pub phase: Tolerant<UpgradePhase>,
    /// The message of the [`HelperFault`] the helper stopped on, for the
    /// operator. Messages differ between releases; nothing decides on them.
    pub helper_error: Option<String>,
    #[serde(default, with = "written_at_text")]
    pub written_at: Option<Timestamp>,
    /// Whether this run replaced a macOS application bundle rather than an
    /// executable. Additive and defaulted: a journal written before bundle
    /// upgrades existed reads as `false`, which is exactly what it was.
    #[serde(default)]
    pub macos_bundle_upgrade: bool,
    /// The sibling staging directory a bundle upgrade extracted into, so the
    /// next boot can remove it without re-deriving it. Additive and defaulted;
    /// `None` for every run that is not a bundle upgrade.
    #[serde(default)]
    pub staging_dir: Option<PathBuf>,
}

pub fn write_journal(path: &Path, journal: &ApplicationUpgradeJournal) -> Result<()> {
    let parent = path.parent().ok_or(RepositoryFault::JournalHasNoParent)?;
    fs::create_dir_all(parent).map_err(RepositoryFault::CreateJournalDirectory)?;
    let bytes = serde_json::to_vec(journal).map_err(RepositoryFault::EncodeJournal)?;
    let temporary = parent.join(format!(".journal-{}.tmp", journal.run_id));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(RepositoryFault::CreateJournal)?;
    file.write_all(&bytes)
        .map_err(RepositoryFault::WriteJournal)?;
    file.sync_all().map_err(RepositoryFault::FlushJournal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
            .map_err(RepositoryFault::ProtectJournal)?;
    }
    activate_journal(&temporary, path)
        .map_err(|error| Error::from(RepositoryFault::ActivateJournal(error)))
}

#[cfg(not(windows))]
fn activate_journal(temporary: &Path, path: &Path) -> std::io::Result<()> {
    fs::rename(temporary, path)
}

/// Atomically replace an existing journal on Windows.
///
/// `std::fs::rename` cannot replace an existing destination there. `MoveFileExW`
/// does, and `MOVEFILE_WRITE_THROUGH` keeps the helper's terminal state durable
/// before it relaunches the application.
#[cfg(windows)]
fn activate_journal(temporary: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
    }

    let existing = temporary
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let replacement = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: Both paths are NUL-terminated UTF-16 buffers that outlive the call.
    if unsafe {
        MoveFileExW(
            existing.as_ptr(),
            replacement.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn load_journal(path: &Path) -> Result<Option<ApplicationUpgradeJournal>> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(RepositoryFault::ReadJournal(error).into());
        }
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|error| Error::from(ValidationFault::InvalidJournal(error)))
}

/// Persist a terminal status observed by the temporary upgrade helper.
///
/// Journal mutation stays with the schema owner rather than duplicating the
/// atomic-write logic inside each application's helper executable.
pub fn application_upgrade_helper_update_journal(
    path: &Path,
    phase: UpgradePhase,
    helper_error: Option<&HelperFault>,
) -> Result<()> {
    let mut journal = load_journal(path)?.ok_or_else(|| NotFoundFault::Journal {
        path: path.to_path_buf(),
    })?;
    journal.phase = Tolerant::Known(phase);
    journal.helper_error = helper_error.map(HelperFault::to_string);
    write_journal(path, &journal)
}

pub fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(RepositoryFault::RemoveFile {
            path: path.to_path_buf(),
            error,
        }
        .into()),
    }
}

pub fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(RepositoryFault::RemoveStagingDirectory {
            path: path.to_path_buf(),
            error,
        }
        .into()),
    }
}

/// The journal's spelling of `written_at`.
///
/// Journals outlive the process that wrote them and are read by other
/// versions of this crate, so the text stays what it has always been: UTC
/// with a `Z`, and a fraction of no, three, six or nine digits, whichever is
/// the shortest that loses nothing.
mod written_at_text {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn text(at: Timestamp) -> String {
        let civil = jiff::tz::Offset::UTC.to_datetime(at);
        let nanos = civil.subsec_nanosecond();
        let fraction = if nanos == 0 {
            String::new()
        } else if nanos % 1_000_000 == 0 {
            format!(".{:03}", nanos / 1_000_000)
        } else if nanos % 1_000 == 0 {
            format!(".{:06}", nanos / 1_000)
        } else {
            format!(".{nanos:09}")
        };
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}Z",
            civil.year(),
            civil.month(),
            civil.day(),
            civil.hour(),
            civil.minute(),
            civil.second(),
        )
    }

    pub(super) fn serialize<S: Serializer>(
        at: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => serializer.serialize_some(&text(*at)),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| text.parse::<Timestamp>().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::InstallerFault;
    use crate::product::test_product::EXAMPLEAPP;

    #[test]
    fn journal_round_trip_is_schema_stable() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("application-upgrade/journal.json");
        let journal = ApplicationUpgradeJournal {
            schema: EXAMPLEAPP.journal_schema.to_string(),
            run_id: "run-1".to_string(),
            expected_version: "0.18.22".to_string(),
            expected_tag: "v0.18.22".to_string(),
            executable_path: PathBuf::from("/opt/exampleapp/exampleapp"),
            backup_path: PathBuf::from("/opt/exampleapp/exampleapp.pre-upgrade-0.18.21"),
            backup_paths: vec![PathBuf::from(
                "/opt/exampleapp/exampleapp.pre-upgrade-0.18.21",
            )],
            phase: Tolerant::Known(UpgradePhase::Restarting),
            helper_error: None,
            written_at: Some(Timestamp::now()),
            macos_bundle_upgrade: false,
            staging_dir: None,
        };
        write_journal(&path, &journal).expect("write journal");
        assert_eq!(load_journal(&path).expect("load journal"), Some(journal));
    }

    #[test]
    fn legacy_journal_without_additive_fields_still_parses() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("application-upgrade/journal.json");
        fs::create_dir_all(path.parent().expect("journal parent")).expect("create parent");
        fs::write(
            &path,
            r#"{
                "schema":"exampleapp.upgrade.journal.v1",
                "run_id":"run-1",
                "expected_version":"0.18.22",
                "expected_tag":"v0.18.22",
                "executable_path":"/opt/exampleapp/exampleapp",
                "backup_path":"/opt/exampleapp/exampleapp.pre-upgrade-0.18.21",
                "phase":"reboot_required",
                "helper_error":null
            }"#,
        )
        .expect("write legacy journal");
        let journal = load_journal(&path)
            .expect("load legacy journal")
            .expect("journal exists");
        assert!(journal.backup_paths.is_empty());
        assert_eq!(journal.written_at, None);
        // The bundle-upgrade fields were added after this journal shape
        // shipped; a journal that predates them describes a run that was not a
        // bundle upgrade, which is exactly what the defaults say.
        assert!(!journal.macos_bundle_upgrade);
        assert_eq!(journal.staging_dir, None);
    }

    #[test]
    fn a_bundle_upgrade_journal_round_trips_its_additive_fields() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("application-upgrade/journal.json");
        let journal = ApplicationUpgradeJournal {
            schema: EXAMPLEAPP.journal_schema.to_string(),
            run_id: "run-2".to_string(),
            expected_version: "1.2.3".to_string(),
            expected_tag: "v1.2.3".to_string(),
            executable_path: PathBuf::from("/Applications/ExampleApp.app"),
            backup_path: PathBuf::from("/Applications/ExampleApp.app.pre-upgrade-1.2.2"),
            backup_paths: vec![PathBuf::from(
                "/Applications/ExampleApp.app.pre-upgrade-1.2.2",
            )],
            phase: Tolerant::Known(UpgradePhase::Restarting),
            helper_error: None,
            written_at: Some(Timestamp::now()),
            macos_bundle_upgrade: true,
            staging_dir: Some(PathBuf::from("/Applications/.exampleapp-upgrade-new-1.2.3")),
        };
        write_journal(&path, &journal).expect("write journal");
        assert_eq!(load_journal(&path).expect("load journal"), Some(journal));
    }

    #[test]
    fn helper_journal_updates_replace_an_existing_journal_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("application-upgrade/journal.json");
        let journal = ApplicationUpgradeJournal {
            schema: EXAMPLEAPP.journal_schema.to_string(),
            run_id: "run-1".to_string(),
            expected_version: "0.18.22".to_string(),
            expected_tag: "v0.18.22".to_string(),
            executable_path: PathBuf::from("C:/ExampleApp/exampleapp.exe"),
            backup_path: PathBuf::from("C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21"),
            backup_paths: vec![PathBuf::from(
                "C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21",
            )],
            phase: Tolerant::Known(UpgradePhase::Restarting),
            helper_error: None,
            written_at: Some(Timestamp::now()),
            macos_bundle_upgrade: false,
            staging_dir: None,
        };
        write_journal(&path, &journal).expect("write journal");

        application_upgrade_helper_update_journal(
            &path,
            UpgradePhase::RebootRequired,
            Some(&InstallerFault::ElevationDeclined.into()),
        )
        .expect("update an existing journal in place");

        let updated = load_journal(&path)
            .expect("load updated journal")
            .expect("journal exists");
        assert_eq!(updated.phase, Tolerant::Known(UpgradePhase::RebootRequired));
        assert_eq!(
            updated.helper_error.as_deref(),
            Some("elevation was declined")
        );
        assert_eq!(updated.run_id, journal.run_id);
        assert_eq!(updated.written_at, journal.written_at);
    }

    const JOURNAL: &str = r#"{"schema":"exampleapp.upgrade.journal.v1","run_id":"run-1","expected_version":"0.18.22","expected_tag":"v0.18.22","executable_path":"C:/ExampleApp/exampleapp.exe","backup_path":"C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21","backup_paths":["C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21"],"phase":"restarting","helper_error":null,"written_at":"2026-08-24T12:00:00.123456Z","macos_bundle_upgrade":false,"staging_dir":null}"#;
    const HELPER_JOURNAL: &str = r#"{"schema":"exampleapp.upgrade.journal.v1","run_id":"run-1","expected_version":"0.18.22","expected_tag":"v0.18.22","executable_path":"C:/ExampleApp/exampleapp.exe","backup_path":"C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21","backup_paths":["C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21"],"phase":"reboot_required","helper_error":"installer exit code 1603; installer log: C:/data/msi-run-1.log","written_at":"2026-08-24T12:00:00.123456Z","macos_bundle_upgrade":false,"staging_dir":null}"#;
    const LATER_JOURNAL: &str = r#"{"schema":"exampleapp.upgrade.journal.v1","run_id":"run-1","expected_version":"0.18.22","expected_tag":"v0.18.22","executable_path":"C:/ExampleApp/exampleapp.exe","backup_path":"C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21","backup_paths":["C:/ExampleApp/exampleapp.exe.pre-upgrade-0.18.21"],"phase":"a_later_phase","helper_error":null,"written_at":"2026-08-24T12:00:00.123456Z","macos_bundle_upgrade":true,"staging_dir":"/Applications/.exampleapp-upgrade-new-1.2.3"}"#;

    /// Journals as release 0.1.7 writes them, and one naming a phase this build
    /// does not know: each reads back and is written again byte for byte.
    #[test]
    fn journals_from_another_release_are_read_and_rewritten_unchanged() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("journal.json");
        for (text, phase) in [
            (JOURNAL, Tolerant::Known(UpgradePhase::Restarting)),
            (
                HELPER_JOURNAL,
                Tolerant::Known(UpgradePhase::RebootRequired),
            ),
            (
                LATER_JOURNAL,
                Tolerant::Unknown("a_later_phase".to_string()),
            ),
        ] {
            fs::write(&path, text).expect("write fixture");
            let journal = load_journal(&path)
                .expect("load journal")
                .expect("journal exists");
            assert_eq!(journal.phase, phase);
            write_journal(&path, &journal).expect("rewrite journal");
            assert_eq!(fs::read_to_string(&path).expect("read journal"), text);
        }
    }

    #[test]
    fn the_helper_stores_the_words_an_earlier_release_stored() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("journal.json");
        fs::write(&path, JOURNAL).expect("write fixture");
        let fault = HelperFault::from(InstallerFault::ExitCode {
            code: 1603,
            log_path: Some(PathBuf::from("C:/data/msi-run-1.log")),
        });
        application_upgrade_helper_update_journal(
            &path,
            UpgradePhase::RebootRequired,
            Some(&fault),
        )
        .expect("update journal");
        assert_eq!(
            fs::read_to_string(&path).expect("read journal"),
            HELPER_JOURNAL
        );
    }

    #[test]
    fn updating_a_missing_journal_names_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("journal.json");
        let error =
            application_upgrade_helper_update_journal(&path, UpgradePhase::Restarting, None)
                .expect_err("there is no journal");
        assert!(matches!(
            &error,
            Error::NotFound(NotFoundFault::Journal { path: missing }) if *missing == path
        ));
        assert_eq!(
            error.to_string(),
            format!(
                "not found: application upgrade journal '{}' was not found",
                path.display()
            )
        );
    }

    #[test]
    fn written_at_keeps_its_spelling() {
        for (seconds, nanos, text) in [
            (1_787_572_800, 0, "2026-08-24T12:00:00Z"),
            (1_787_572_800, 500_000_000, "2026-08-24T12:00:00.500Z"),
            (1_787_572_800, 123_456_000, "2026-08-24T12:00:00.123456Z"),
            (1_787_572_800, 123_456_789, "2026-08-24T12:00:00.123456789Z"),
            (0, 1_000_000, "1970-01-01T00:00:00.001Z"),
        ] {
            let at = jiff::Timestamp::new(seconds, nanos).expect("in range");
            assert_eq!(super::written_at_text::text(at), text);
            assert_eq!(text.parse::<jiff::Timestamp>().ok(), Some(at), "{text}");
        }
        // Spellings other writers of this file have used.
        for text in [
            "2026-08-24T12:00:00+00:00",
            "2026-08-24T12:00:00.5Z",
            "2026-08-24T06:00:00-06:00",
        ] {
            let read: Option<jiff::Timestamp> = text.parse().ok();
            assert_eq!(read.map(|at| at.as_second()), Some(1_787_572_800), "{text}");
        }
    }
}
