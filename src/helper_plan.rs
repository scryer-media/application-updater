//! The durable plan the temporary Windows upgrade helper consumes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ProductDescriptor;

/// Total budget the helper may spend waiting for the previous process tree to
/// exit and for the installed executables to be released.
pub const APPLICATION_UPGRADE_HELPER_WAIT_BUDGET: Duration = Duration::from_secs(60);

/// How much of [`APPLICATION_UPGRADE_HELPER_WAIT_BUDGET`] the helper spends
/// waiting for the processes the plan names to exit on their own. Whatever is
/// still running afterwards is stopped by name, which takes at most
/// [`crate::windows_process::StopPolicy::DEFAULT`]'s budget, and the rest of
/// the budget is left for the portable file-release probe.
pub const APPLICATION_UPGRADE_OWNER_EXIT_WAIT: Duration = Duration::from_secs(30);

/// Durable instructions consumed by the temporary Windows upgrade helper.
///
/// The schema is frozen: a helper built from one release must be able to read a
/// plan written by another.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationUpgradeHelperPlan {
    pub schema: String,
    pub mode: ApplicationUpgradeHelperMode,
    pub owner: ApplicationUpgradeHelperOwner,
    pub journal_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_path: Option<PathBuf>,
    pub install_dir: PathBuf,
    /// Process ids the helper must observe exiting before it touches the
    /// installation. An empty list is legal: older plans predate this field and
    /// fall back to the file-release probe alone.
    #[serde(default)]
    pub wait_process_ids: Vec<u32>,
    #[serde(default)]
    pub replace: Vec<ApplicationUpgradeHelperReplacement>,
    pub backup_suffix: String,
    pub relaunch: ApplicationUpgradeHelperRelaunch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_shutdown_program: Option<PathBuf>,
    pub expected_version: String,
    pub expected_tag: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationUpgradeHelperMode {
    /// Swap the executables staged from a portable `.tar.gz` upgrade artifact.
    Portable,
    Msi,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationUpgradeHelperOwner {
    Direct,
    Tray,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationUpgradeHelperReplacement {
    pub from_staged: PathBuf,
    pub to_install: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationUpgradeHelperRelaunch {
    pub program: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: PathBuf,
}

impl ApplicationUpgradeHelperPlan {
    pub fn validate(&self, product: &ProductDescriptor) -> Result<(), String> {
        if self.schema != product.helper_plan_schema {
            return Err(format!(
                "unsupported upgrade helper plan schema '{}'",
                self.schema
            ));
        }
        if self.journal_path.as_os_str().is_empty()
            || self.install_dir.as_os_str().is_empty()
            || self.relaunch.program.as_os_str().is_empty()
            || self.relaunch.cwd.as_os_str().is_empty()
            || self.expected_version.trim().is_empty()
            || self.expected_tag.trim().is_empty()
        {
            return Err(
                "upgrade helper plan contains an empty required path or version".to_string(),
            );
        }
        if !self.backup_suffix.starts_with(".pre-upgrade-")
            || self.backup_suffix.contains('/')
            || self.backup_suffix.contains('\\')
        {
            return Err("upgrade helper plan has an unsafe backup suffix".to_string());
        }
        if self.owner == ApplicationUpgradeHelperOwner::Tray && self.tray_shutdown_program.is_none()
        {
            return Err(
                "tray-owned upgrade helper plan requires a tray shutdown program".to_string(),
            );
        }

        match self.mode {
            ApplicationUpgradeHelperMode::Portable => {
                let staged_dir = self.staged_dir.as_deref().ok_or_else(|| {
                    "portable upgrade helper plan requires staged_dir".to_string()
                })?;
                if self.msi_path.is_some() || self.replace.len() != 2 {
                    return Err(
                        "portable upgrade helper plan requires exactly two replacements and no MSI"
                            .to_string(),
                    );
                }
                let mut names = self
                    .replace
                    .iter()
                    .map(|replacement| {
                        if !replacement.from_staged.starts_with(staged_dir)
                            || replacement.to_install.parent() != Some(self.install_dir.as_path())
                        {
                            return Err(
                                "portable upgrade helper plan has a replacement outside its declared directories"
                                    .to_string(),
                            );
                        }
                        replacement
                            .to_install
                            .file_name()
                            .and_then(|name| name.to_str())
                            .ok_or_else(|| {
                                "portable upgrade helper plan has an invalid replacement name"
                                    .to_string()
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                names.sort_unstable();
                let mut expected = product.windows_replacement_executables();
                expected.sort_unstable();
                if names != expected {
                    return Err(format!(
                        "portable upgrade helper plan must replace {} and {}",
                        product.windows_server_executable, product.windows_tray_executable
                    ));
                }
            }
            ApplicationUpgradeHelperMode::Msi => {
                if self.staged_dir.is_some() || !self.replace.is_empty() {
                    return Err(
                        "MSI upgrade helper plan must not contain staged replacements".to_string(),
                    );
                }
                if self.msi_path.is_none() {
                    return Err("MSI upgrade helper plan requires msi_path".to_string());
                }
            }
        }
        Ok(())
    }
}

/// The two atomic renames used for a single portable executable replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableReplacementOperations {
    pub retain_backup_from: PathBuf,
    pub retain_backup_to: PathBuf,
    pub install_from: PathBuf,
    pub install_to: PathBuf,
}

pub fn portable_replacement_operations(
    replacement: &ApplicationUpgradeHelperReplacement,
    backup_suffix: &str,
) -> PortableReplacementOperations {
    PortableReplacementOperations {
        retain_backup_from: replacement.to_install.clone(),
        retain_backup_to: PathBuf::from(format!(
            "{}{}",
            replacement.to_install.display(),
            backup_suffix
        )),
        install_from: replacement.from_staged.clone(),
        install_to: replacement.to_install.clone(),
    }
}

/// Where a staged member is copied, beside its installed path, when the two are
/// on different volumes.
pub fn staged_copy_path(install_to: &Path) -> PathBuf {
    PathBuf::from(format!("{}.staged", install_to.display()))
}

/// Install one staged member at its installed path.
///
/// A rename cannot cross volumes, and the staging directory lives under the
/// host's data directory while the executables may be installed on any drive.
/// A member staged on another volume is copied beside its installed path and
/// that copy is renamed into place, so the installed path is always filled by
/// a rename.
///
/// Returns the operations as carried out: `install_from` is the path the member
/// was renamed from, which is where a rollback returns it.
pub fn install_staged_member<R, C>(
    operations: &PortableReplacementOperations,
    rename: R,
    copy: C,
) -> std::io::Result<PortableReplacementOperations>
where
    R: Fn(&Path, &Path) -> std::io::Result<()>,
    C: Fn(&Path, &Path) -> std::io::Result<()>,
{
    match rename(&operations.install_from, &operations.install_to) {
        Ok(()) => Ok(operations.clone()),
        Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
            let copied = staged_copy_path(&operations.install_to);
            copy(&operations.install_from, &copied)?;
            rename(&copied, &operations.install_to)?;
            Ok(PortableReplacementOperations {
                install_from: copied,
                ..operations.clone()
            })
        }
        Err(error) => Err(error),
    }
}

/// Rename operations that undo replacements in reverse order.
///
/// `completed` contains replacements for which the staged member was installed,
/// as [`install_staged_member`] returned them.
/// `backup_only` is the replacement whose original executable was moved aside but
/// whose staged member could not be installed.
pub fn portable_replacement_rollback_operations(
    completed: &[PortableReplacementOperations],
    backup_only: Option<&PortableReplacementOperations>,
) -> Vec<(PathBuf, PathBuf)> {
    let mut rollback = Vec::new();
    if let Some(backup_only) = backup_only {
        rollback.push((
            backup_only.retain_backup_to.clone(),
            backup_only.retain_backup_from.clone(),
        ));
    }
    for operation in completed.iter().rev() {
        rollback.push((operation.install_to.clone(), operation.install_from.clone()));
        rollback.push((
            operation.retain_backup_to.clone(),
            operation.retain_backup_from.clone(),
        ));
    }
    rollback
}

/// The copies beside installed paths that a rolled-back replacement leaves
/// behind, for the helper to remove once the rollback has succeeded.
///
/// A completed member that was installed from a copy is renamed back to that
/// copy by the rollback. The member that failed to install may have left a
/// whole or partial copy. Each path is [`staged_copy_path`] of an installed
/// path, never the installed path, its backup, or anything in the staging
/// directory.
pub fn staged_copies_left_behind(
    completed: &[PortableReplacementOperations],
    backup_only: Option<&PortableReplacementOperations>,
) -> Vec<PathBuf> {
    let returned_to_copy = completed
        .iter()
        .filter(|operation| operation.install_from == staged_copy_path(&operation.install_to))
        .map(|operation| operation.install_from.clone());
    let failed = backup_only.map(|operation| staged_copy_path(&operation.install_to));
    returned_to_copy.chain(failed).collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MsiHelperJournalTransition {
    Restarting,
    RebootRequired,
    HelperError(String),
}

/// Translate the Windows installer/UAC status into the durable journal state.
pub fn msi_exit_code_transition(code: u32) -> MsiHelperJournalTransition {
    match code {
        0 => MsiHelperJournalTransition::Restarting,
        3010 => MsiHelperJournalTransition::RebootRequired,
        1223 => MsiHelperJournalTransition::HelperError("elevation was declined".to_string()),
        code => MsiHelperJournalTransition::HelperError(format!("installer exit code {code}")),
    }
}

/// [`msi_exit_code_transition`], naming the installer's verbose log in every
/// failure the installer itself reported. A declined elevation never started
/// the installer, so it has no log to name.
pub fn msi_exit_code_transition_with_log(
    code: u32,
    log_path: Option<&Path>,
) -> MsiHelperJournalTransition {
    match (msi_exit_code_transition(code), log_path) {
        (MsiHelperJournalTransition::HelperError(message), Some(log_path)) if code != 1223 => {
            MsiHelperJournalTransition::HelperError(format!(
                "{message}; installer log: {}",
                log_path.display()
            ))
        }
        (transition, _) => transition,
    }
}

/// The `msiexec` arguments the helper runs an install with: a basic-UI
/// install that never restarts the machine itself, logging verbosely to
/// `log_path` when there is one.
pub fn msiexec_install_parameters(msi_path: &Path, log_path: Option<&Path>) -> String {
    let mut parameters = format!("/i \"{}\" /passive /norestart", msi_path.display());
    if let Some(log_path) = log_path {
        parameters.push_str(&format!(" /l*v \"{}\"", log_path.display()));
    }
    parameters
}

/// Whether an installer exit code represents a successful installation.
pub fn msi_install_succeeded(code: u32) -> bool {
    matches!(code, 0 | 3010)
}

/// Whether the helper must re-register the per-user tray Run value.
///
/// Shipped MSIs still carry an unconditional unregister custom action, so a
/// major upgrade performed by them silently drops a user's "start at login"
/// preference. The helper restores it only when it was set before the install,
/// the install succeeded, and the value is gone afterwards.
pub fn should_restore_tray_startup(
    was_registered: bool,
    still_registered: bool,
    install_succeeded: bool,
) -> bool {
    was_registered && !still_registered && install_succeeded
}

/// Whether the helper must probe installed executables for write access.
///
/// `msiexec` owns in-use file semantics for MSI installs, so probing there only
/// produces false negatives; the process wait is the gate instead.
pub fn helper_write_probe_required(mode: ApplicationUpgradeHelperMode) -> bool {
    match mode {
        ApplicationUpgradeHelperMode::Portable => true,
        ApplicationUpgradeHelperMode::Msi => false,
    }
}

/// Verdict for a single failed write probe against an installed executable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteProbeOutcome {
    /// The file is being shared by a process that is still exiting; retry.
    Retry,
    /// The helper will never be allowed to write this file; fail immediately.
    Fatal(&'static str),
}

/// Message reported when the helper lacks write permission on the installation.
pub const WRITE_PROBE_PERMISSION_DENIED: &str = "no write permission for installed executables";

/// Classify a failed write probe so a permanent denial is not retried for a minute.
///
/// Windows surfaces a sharing violation (os error 32) as an error kind that is
/// not `PermissionDenied`, while `ERROR_ACCESS_DENIED` (os error 5) maps to
/// `PermissionDenied`. Only the former is worth retrying.
pub fn classify_write_probe_error(
    kind: std::io::ErrorKind,
    raw_os_error: Option<i32>,
) -> WriteProbeOutcome {
    if kind == std::io::ErrorKind::PermissionDenied || raw_os_error == Some(5) {
        return WriteProbeOutcome::Fatal(WRITE_PROBE_PERMISSION_DENIED);
    }
    WriteProbeOutcome::Retry
}

/// Whether a failure to open a process handle means that process already exited.
///
/// `ERROR_INVALID_PARAMETER` is returned for a process id that no longer exists;
/// `ERROR_ACCESS_DENIED` is returned when the id has been recycled into a
/// process this helper may not touch. Neither can be waited on, and in both
/// cases the process the plan named is gone.
pub fn open_process_failure_means_exited(win32_error: u32) -> bool {
    matches!(win32_error, 5 | 87)
}

/// Remaining slice of the helper wait budget, or `None` once it is exhausted.
pub fn helper_wait_remaining(elapsed: Duration, budget: Duration) -> Option<Duration> {
    budget.checked_sub(elapsed).filter(|left| !left.is_zero())
}

/// Whether a reboot-required journal can be completed on this boot.
pub fn reboot_required_completion_allowed(
    written_at: Option<DateTime<Utc>>,
    boot_time: Option<DateTime<Utc>>,
    expected_version_booted: bool,
    expected_executable_booted: bool,
) -> bool {
    reboot_required_outcome(
        written_at,
        boot_time,
        expected_version_booted,
        expected_executable_booted,
    ) == RebootRequiredOutcome::Complete
}

/// What a boot means for a run the installer left waiting on a reboot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RebootRequiredOutcome {
    /// The system restarted and the expected version is what booted.
    Complete,
    /// No restart is evident since the run was written; the run keeps waiting.
    AwaitReboot,
    /// The system restarted after the run was written, yet a version other
    /// than the expected one booted: the install the reboot was meant to
    /// finish never happened, and waiting longer cannot change that.
    NotInstalled,
}

/// Classify a reboot-required run on this boot.
///
/// `written_at` is when the run was handed to the installer (the host may fall
/// back to the run's own start time for a journal that predates the field);
/// `boot_time` is when the operating system last started. Without both there
/// is no evidence of a restart, so the run keeps waiting.
///
/// A restart that brought back the expected version on a different executable
/// path keeps waiting too: that is the existing completion rule, and it is not
/// evidence that the install failed.
pub fn reboot_required_outcome(
    written_at: Option<DateTime<Utc>>,
    boot_time: Option<DateTime<Utc>>,
    expected_version_booted: bool,
    expected_executable_booted: bool,
) -> RebootRequiredOutcome {
    let rebooted = written_at
        .zip(boot_time)
        .is_some_and(|(written_at, boot_time)| boot_time > written_at);
    match (
        rebooted,
        expected_version_booted,
        expected_executable_booted,
    ) {
        (true, true, true) => RebootRequiredOutcome::Complete,
        (true, false, _) => RebootRequiredOutcome::NotInstalled,
        _ => RebootRequiredOutcome::AwaitReboot,
    }
}

pub fn path_is_within(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::product::test_product::EXAMPLEAPP;
    use chrono::TimeZone;

    fn portable_plan() -> ApplicationUpgradeHelperPlan {
        ApplicationUpgradeHelperPlan {
            schema: EXAMPLEAPP.helper_plan_schema.to_string(),
            mode: ApplicationUpgradeHelperMode::Portable,
            owner: ApplicationUpgradeHelperOwner::Tray,
            journal_path: PathBuf::from("C:/data/application-upgrade/journal.json"),
            staged_dir: Some(PathBuf::from(
                "C:/data/application-upgrade/staging/extracted",
            )),
            msi_path: None,
            install_dir: PathBuf::from("C:/Program Files/ExampleApp"),
            wait_process_ids: vec![4242],
            replace: vec![
                ApplicationUpgradeHelperReplacement {
                    from_staged: PathBuf::from(
                        "C:/data/application-upgrade/staging/extracted/exampleapp.exe",
                    ),
                    to_install: PathBuf::from("C:/Program Files/ExampleApp/exampleapp.exe"),
                },
                ApplicationUpgradeHelperReplacement {
                    from_staged: PathBuf::from(
                        "C:/data/application-upgrade/staging/extracted/exampleapp-tray.exe",
                    ),
                    to_install: PathBuf::from("C:/Program Files/ExampleApp/exampleapp-tray.exe"),
                },
            ],
            backup_suffix: ".pre-upgrade-1.2.3".to_string(),
            relaunch: ApplicationUpgradeHelperRelaunch {
                program: PathBuf::from("C:/Program Files/ExampleApp/exampleapp-tray.exe"),
                args: vec!["--login-start".to_string()],
                cwd: PathBuf::from("C:/Program Files/ExampleApp"),
            },
            tray_shutdown_program: Some(PathBuf::from(
                "C:/Program Files/ExampleApp/exampleapp-tray.exe",
            )),
            expected_version: "1.2.4".to_string(),
            expected_tag: "v1.2.4".to_string(),
        }
    }

    #[test]
    fn helper_plan_round_trips_and_validates() {
        let plan = portable_plan();
        let decoded: ApplicationUpgradeHelperPlan =
            serde_json::from_slice(&serde_json::to_vec(&plan).expect("encode plan"))
                .expect("decode plan");
        assert_eq!(decoded, plan);
        decoded.validate(&EXAMPLEAPP).expect("valid plan");
    }

    #[test]
    fn helper_plan_rejects_invalid_mode_specific_fields() {
        let mut plan = portable_plan();
        plan.replace.pop();
        assert!(plan.validate(&EXAMPLEAPP).is_err());

        let mut plan = portable_plan();
        plan.backup_suffix = "../escape".to_string();
        assert!(plan.validate(&EXAMPLEAPP).is_err());
    }

    #[test]
    fn msi_helper_plan_requires_only_the_installer_path() {
        let mut plan = portable_plan();
        plan.mode = ApplicationUpgradeHelperMode::Msi;
        plan.owner = ApplicationUpgradeHelperOwner::Direct;
        plan.staged_dir = None;
        plan.msi_path = Some(PathBuf::from(
            "C:/data/application-upgrade/staging/artifact",
        ));
        plan.replace.clear();
        plan.tray_shutdown_program = None;
        plan.relaunch = ApplicationUpgradeHelperRelaunch {
            program: PathBuf::from("C:/Program Files/ExampleApp/exampleapp.exe"),
            args: Vec::new(),
            cwd: PathBuf::from("C:/Program Files/ExampleApp"),
        };
        plan.validate(&EXAMPLEAPP).expect("valid MSI plan");
        let value = serde_json::to_value(plan).expect("encode MSI plan");
        assert!(value.get("staged_dir").is_none());
        assert!(value.get("msi_path").is_some());
    }

    #[test]
    fn helper_plan_without_wait_process_ids_still_parses_and_validates() {
        let plan = portable_plan();
        let mut value = serde_json::to_value(&plan).expect("encode plan");
        value
            .as_object_mut()
            .expect("plan object")
            .remove("wait_process_ids");
        let decoded: ApplicationUpgradeHelperPlan =
            serde_json::from_value(value).expect("decode legacy plan");
        assert!(decoded.wait_process_ids.is_empty());
        decoded
            .validate(&EXAMPLEAPP)
            .expect("legacy plan stays valid");
    }

    #[test]
    fn write_probe_is_required_only_for_portable_replacements() {
        assert!(helper_write_probe_required(
            ApplicationUpgradeHelperMode::Portable
        ));
        assert!(!helper_write_probe_required(
            ApplicationUpgradeHelperMode::Msi
        ));
    }

    #[test]
    fn access_denied_write_probes_are_fatal_while_sharing_violations_retry() {
        assert_eq!(
            classify_write_probe_error(std::io::ErrorKind::PermissionDenied, Some(5)),
            WriteProbeOutcome::Fatal(WRITE_PROBE_PERMISSION_DENIED)
        );
        // Windows reports a sharing violation (os error 32) through a kind that
        // is not PermissionDenied; that is the only case worth retrying.
        assert_eq!(
            classify_write_probe_error(std::io::ErrorKind::Other, Some(32)),
            WriteProbeOutcome::Retry
        );
        assert_eq!(
            classify_write_probe_error(std::io::ErrorKind::NotFound, Some(2)),
            WriteProbeOutcome::Retry
        );
        // A permission denial without a raw os error is still fatal.
        assert_eq!(
            classify_write_probe_error(std::io::ErrorKind::PermissionDenied, None),
            WriteProbeOutcome::Fatal(WRITE_PROBE_PERMISSION_DENIED)
        );
    }

    #[test]
    fn unopenable_process_ids_count_as_exited_only_for_gone_processes() {
        assert!(open_process_failure_means_exited(87));
        assert!(open_process_failure_means_exited(5));
        assert!(!open_process_failure_means_exited(8));
    }

    #[test]
    fn helper_wait_budget_runs_out_exactly_once() {
        assert_eq!(
            helper_wait_remaining(
                Duration::from_secs(10),
                APPLICATION_UPGRADE_HELPER_WAIT_BUDGET
            ),
            Some(Duration::from_secs(50))
        );
        assert_eq!(
            helper_wait_remaining(
                APPLICATION_UPGRADE_HELPER_WAIT_BUDGET,
                APPLICATION_UPGRADE_HELPER_WAIT_BUDGET
            ),
            None
        );
        assert_eq!(
            helper_wait_remaining(
                Duration::from_secs(61),
                APPLICATION_UPGRADE_HELPER_WAIT_BUDGET
            ),
            None
        );
    }

    #[test]
    fn tray_startup_is_restored_only_after_a_successful_install_erased_it() {
        assert!(msi_install_succeeded(0));
        assert!(msi_install_succeeded(3010));
        assert!(!msi_install_succeeded(1603));

        assert!(should_restore_tray_startup(true, false, true));
        assert!(!should_restore_tray_startup(false, false, true));
        assert!(!should_restore_tray_startup(true, true, true));
        assert!(!should_restore_tray_startup(true, false, false));
    }

    #[test]
    fn msi_exit_codes_map_to_durable_transitions() {
        assert_eq!(
            msi_exit_code_transition(0),
            MsiHelperJournalTransition::Restarting
        );
        assert_eq!(
            msi_exit_code_transition(3010),
            MsiHelperJournalTransition::RebootRequired
        );
        assert_eq!(
            msi_exit_code_transition(1223),
            MsiHelperJournalTransition::HelperError("elevation was declined".to_string())
        );
        assert_eq!(
            msi_exit_code_transition(1603),
            MsiHelperJournalTransition::HelperError("installer exit code 1603".to_string())
        );
    }

    #[test]
    fn installer_failures_name_the_verbose_log_and_successes_are_unchanged() {
        let log = PathBuf::from("C:/data/application-upgrade/msi-run-1.log");
        assert_eq!(
            msi_exit_code_transition_with_log(1603, Some(&log)),
            MsiHelperJournalTransition::HelperError(format!(
                "installer exit code 1603; installer log: {}",
                log.display()
            ))
        );
        assert_eq!(
            msi_exit_code_transition_with_log(1223, Some(&log)),
            MsiHelperJournalTransition::HelperError("elevation was declined".to_string())
        );
        assert_eq!(
            msi_exit_code_transition_with_log(0, Some(&log)),
            MsiHelperJournalTransition::Restarting
        );
        assert_eq!(
            msi_exit_code_transition_with_log(3010, Some(&log)),
            MsiHelperJournalTransition::RebootRequired
        );
        assert_eq!(
            msi_exit_code_transition_with_log(1603, None),
            MsiHelperJournalTransition::HelperError("installer exit code 1603".to_string())
        );
    }

    #[test]
    fn msiexec_runs_passive_without_restarting_and_logs_when_asked() {
        let msi = PathBuf::from("C:/data/application-upgrade/staging/artifact");
        let log = PathBuf::from("C:/data/application-upgrade/msi-run-1.log");
        assert_eq!(
            msiexec_install_parameters(&msi, None),
            format!("/i \"{}\" /passive /norestart", msi.display())
        );
        assert_eq!(
            msiexec_install_parameters(&msi, Some(&log)),
            format!(
                "/i \"{}\" /passive /norestart /l*v \"{}\"",
                msi.display(),
                log.display()
            )
        );
    }

    #[test]
    fn the_owner_wait_and_a_default_stop_leave_budget_for_the_file_probe() {
        let used = APPLICATION_UPGRADE_OWNER_EXIT_WAIT
            + crate::windows_process::StopPolicy::DEFAULT.budget();
        assert!(used < APPLICATION_UPGRADE_HELPER_WAIT_BUDGET);
    }

    #[test]
    fn replacement_rollback_reverses_completed_members_before_restoring_backups() {
        let plan = portable_plan();
        let operations = plan
            .replace
            .iter()
            .map(|replacement| portable_replacement_operations(replacement, &plan.backup_suffix))
            .collect::<Vec<_>>();
        assert_eq!(
            portable_replacement_rollback_operations(&operations, None),
            vec![
                (
                    operations[1].install_to.clone(),
                    operations[1].install_from.clone()
                ),
                (
                    operations[1].retain_backup_to.clone(),
                    operations[1].retain_backup_from.clone()
                ),
                (
                    operations[0].install_to.clone(),
                    operations[0].install_from.clone()
                ),
                (
                    operations[0].retain_backup_to.clone(),
                    operations[0].retain_backup_from.clone()
                ),
            ]
        );
        assert_eq!(
            portable_replacement_rollback_operations(&operations[..1], Some(&operations[1]))[0],
            (
                operations[1].retain_backup_to.clone(),
                operations[1].retain_backup_from.clone()
            )
        );
    }

    type Moves = std::cell::RefCell<Vec<(&'static str, PathBuf, PathBuf)>>;

    fn first_operations() -> PortableReplacementOperations {
        let plan = portable_plan();
        portable_replacement_operations(&plan.replace[0], &plan.backup_suffix)
    }

    fn record<'a>(
        moves: &'a Moves,
        step: &'static str,
    ) -> impl Fn(&Path, &Path) -> std::io::Result<()> + 'a {
        move |from, to| {
            moves
                .borrow_mut()
                .push((step, from.to_path_buf(), to.to_path_buf()));
            Ok(())
        }
    }

    #[test]
    fn a_member_staged_on_the_install_volume_is_renamed_into_place() {
        let operations = first_operations();
        let moves = Moves::default();
        let installed = install_staged_member(
            &operations,
            record(&moves, "rename"),
            record(&moves, "copy"),
        )
        .expect("install");
        assert_eq!(installed, operations);
        assert_eq!(
            moves.into_inner(),
            vec![(
                "rename",
                operations.install_from.clone(),
                operations.install_to.clone()
            )]
        );
    }

    #[test]
    fn a_member_staged_on_another_volume_is_copied_beside_its_target_then_renamed() {
        let operations = first_operations();
        let copied = staged_copy_path(&operations.install_to);
        assert_eq!(copied.parent(), operations.install_to.parent());
        let moves = Moves::default();
        let installed = install_staged_member(
            &operations,
            |from, to| {
                if from == operations.install_from {
                    return Err(std::io::ErrorKind::CrossesDevices.into());
                }
                record(&moves, "rename")(from, to)
            },
            record(&moves, "copy"),
        )
        .expect("install");
        assert_eq!(
            moves.into_inner(),
            vec![
                ("copy", operations.install_from.clone(), copied.clone()),
                ("rename", copied.clone(), operations.install_to.clone()),
            ]
        );
        // A rollback returns the member to the copy beside it, which is on the
        // same volume, never to the staging directory it could not leave by rename.
        assert_eq!(
            portable_replacement_rollback_operations(&[installed], None),
            vec![
                (operations.install_to.clone(), copied),
                (
                    operations.retain_backup_to.clone(),
                    operations.retain_backup_from.clone()
                ),
            ]
        );
    }

    #[test]
    fn a_rollback_leaves_only_copies_beside_installed_paths_to_remove() {
        let plan = portable_plan();
        let operations = plan
            .replace
            .iter()
            .map(|replacement| portable_replacement_operations(replacement, &plan.backup_suffix))
            .collect::<Vec<_>>();
        // Renamed straight from staging: the rollback returns it there, so
        // nothing beside the installed path is left.
        assert!(staged_copies_left_behind(&operations[..1], None).is_empty());

        let first_copy = staged_copy_path(&operations[0].install_to);
        let installed_from_copy = PortableReplacementOperations {
            install_from: first_copy.clone(),
            ..operations[0].clone()
        };
        let left = staged_copies_left_behind(&[installed_from_copy], Some(&operations[1]));
        assert_eq!(
            left,
            vec![first_copy, staged_copy_path(&operations[1].install_to)]
        );
        for path in &left {
            for operation in &operations {
                assert_ne!(path, &operation.install_to);
                assert_ne!(path, &operation.retain_backup_to);
                assert_ne!(path, &operation.install_from);
            }
        }
    }

    #[test]
    fn an_install_that_fails_for_another_reason_copies_nothing() {
        let operations = first_operations();
        let moves = Moves::default();
        let error = install_staged_member(
            &operations,
            |_, _| Err(std::io::ErrorKind::PermissionDenied.into()),
            record(&moves, "copy"),
        )
        .expect_err("install must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(moves.into_inner().is_empty());
    }

    #[test]
    fn a_failed_copy_across_volumes_fails_the_install_without_a_second_rename() {
        let operations = first_operations();
        let renames = std::cell::Cell::new(0_u32);
        let error = install_staged_member(
            &operations,
            |_, _| {
                renames.set(renames.get() + 1);
                Err(std::io::ErrorKind::CrossesDevices.into())
            },
            |_, _| Err(std::io::ErrorKind::StorageFull.into()),
        )
        .expect_err("install must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(renames.get(), 1);
    }

    #[test]
    fn a_restart_that_brought_back_another_version_means_the_install_never_happened() {
        let written_at = Utc.with_ymd_and_hms(2026, 8, 24, 12, 0, 0).single();
        let rebooted = Utc.with_ymd_and_hms(2026, 8, 24, 12, 1, 0).single();
        let not_rebooted = Utc.with_ymd_and_hms(2026, 8, 24, 11, 59, 0).single();
        assert_eq!(
            reboot_required_outcome(written_at, rebooted, false, true),
            RebootRequiredOutcome::NotInstalled
        );
        assert_eq!(
            reboot_required_outcome(written_at, rebooted, false, false),
            RebootRequiredOutcome::NotInstalled
        );
        // Before any restart the old version booting is exactly what a
        // pending install looks like.
        assert_eq!(
            reboot_required_outcome(written_at, not_rebooted, false, true),
            RebootRequiredOutcome::AwaitReboot
        );
        // The boot time equal to the write is not a restart after it.
        assert_eq!(
            reboot_required_outcome(written_at, written_at, false, true),
            RebootRequiredOutcome::AwaitReboot
        );
        // Without both timestamps there is no evidence either way.
        assert_eq!(
            reboot_required_outcome(None, rebooted, false, true),
            RebootRequiredOutcome::AwaitReboot
        );
        assert_eq!(
            reboot_required_outcome(written_at, None, false, true),
            RebootRequiredOutcome::AwaitReboot
        );
        // The expected version from another executable keeps waiting, as the
        // completion rule always has.
        assert_eq!(
            reboot_required_outcome(written_at, rebooted, true, false),
            RebootRequiredOutcome::AwaitReboot
        );
        assert_eq!(
            reboot_required_outcome(written_at, rebooted, true, true),
            RebootRequiredOutcome::Complete
        );
    }

    #[test]
    fn reboot_completion_requires_a_boot_after_the_journal_write() {
        let written_at = Utc.with_ymd_and_hms(2026, 8, 24, 12, 0, 0).single();
        let rebooted = Utc.with_ymd_and_hms(2026, 8, 24, 12, 1, 0).single();
        let not_rebooted = Utc.with_ymd_and_hms(2026, 8, 24, 11, 59, 0).single();
        assert!(reboot_required_completion_allowed(
            written_at, rebooted, true, true
        ));
        assert!(!reboot_required_completion_allowed(
            written_at,
            not_rebooted,
            true,
            true
        ));
        assert!(!reboot_required_completion_allowed(
            None, rebooted, true, true
        ));
        assert!(!reboot_required_completion_allowed(
            written_at, rebooted, false, true
        ));
    }
}
