//! The causes behind [`Error`].
//!
//! Every failure this crate reports is a variant here. Messages are derived
//! from the variant, and an error another library returned is kept inside it.

use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::Error;
use crate::manifest::{UpgradeArchitecture, UpgradeChannel, UpgradePlatform};

/// Why a manifest, plan, archive, journal or installation was refused.
#[derive(Debug, thiserror::Error)]
pub enum ValidationFault {
    #[error(transparent)]
    Manifest(#[from] ManifestFault),
    #[error(transparent)]
    Archive(#[from] ArchiveFault),
    #[error(transparent)]
    HelperPlan(#[from] HelperPlanFault),

    #[error("upgrade manifest signature verification failed: {0}")]
    ManifestSignature(#[source] artifact_trust::Error),
    #[error("{file} exceeds the maximum size of {cap} bytes")]
    FetchTooLarge { file: UpgradeManifestFile, cap: u64 },

    #[error("no application upgrade artifact is available for operating system {os}")]
    UnsupportedOperatingSystem { os: &'static str },
    #[error("no application upgrade artifact is available for architecture {arch}")]
    UnsupportedArchitecture { arch: &'static str },
    #[error("no upgrade artifact is available for this platform")]
    NoArtifactForPlatform,
    #[error("application upgrade installation is not eligible")]
    InstallationNotEligible,

    #[error("upgrade artifact exceeds the manifest size")]
    ArtifactTooLarge,
    #[error("upgrade artifact size mismatch: expected {expected} bytes, received {received}")]
    ArtifactSizeMismatch { expected: u64, received: u64 },
    #[error("invalid manifest BLAKE3 hash: {0}")]
    InvalidManifestHash(#[source] blake3::HexError),
    #[error("upgrade artifact BLAKE3 hash does not match the manifest")]
    ArtifactHashMismatch,

    #[error("portable replacement is only available for portable installations")]
    NotPortable,
    #[error("portable replacement is not available on this platform")]
    PortableUnavailable,
    #[error("running executable has no parent directory")]
    ExecutableHasNoParent,
    #[error("refusing to overwrite existing application backup '{}'", .path.display())]
    BackupExists { path: PathBuf },

    #[error("bundle replacement is only available for macOS application-bundle installations")]
    NotAppBundle,
    #[error("running executable '{}' is not inside a macOS application bundle", .path.display())]
    ExecutableOutsideBundle { path: PathBuf },
    #[error("running application bundle '{}' is not '{expected}'", .path.display())]
    UnexpectedBundle {
        path: PathBuf,
        expected: &'static str,
    },
    #[error("running application bundle has no parent directory")]
    BundleHasNoParent,
    /// `codesign` refused the bundle; `report` is what it printed.
    #[error("staged application bundle failed signature verification: {report}")]
    BundleSignature { report: String },
    #[error("application bundle verification is only available on macOS")]
    BundleVerificationUnavailable,
    #[error("refusing to remove '{}': not an application upgrade directory", .path.display())]
    NotUpgradeDirectory { path: PathBuf },

    #[error("portable Windows upgrade handoff requires an artifact")]
    HandoffWithoutArtifact,
    #[error("portable Windows upgrade handoff requires an extracted directory")]
    HandoffWithoutExtractedDirectory,
    #[error("MSI Windows upgrade handoff requires an installer path")]
    HandoffWithoutInstaller,

    #[error("invalid application upgrade journal: {0}")]
    InvalidJournal(#[source] serde_json::Error),
}

/// Why a signed release manifest was refused.
#[derive(Debug, thiserror::Error)]
pub enum ManifestFault {
    #[error("upgrade manifest exceeds the maximum size of {max} bytes")]
    TooLarge { max: u64 },
    #[error("invalid upgrade manifest JSON: {0}")]
    Json(#[source] serde_json::Error),
    #[error("unsupported upgrade manifest schema '{found}'; expected '{expected}'")]
    UnsupportedSchema {
        found: String,
        expected: &'static str,
    },
    #[error("upgrade manifest tag must not be empty")]
    EmptyTag,
    #[error("upgrade manifest version must not be empty")]
    EmptyVersion,
    #[error("upgrade manifest version must be a major.minor.patch semver: {0}")]
    InvalidVersion(#[source] semver::Error),
    #[error(
        "upgrade manifest version must be a major.minor.patch semver without prerelease or build metadata"
    )]
    PrereleaseVersion,
    #[error(
        "duplicate upgrade manifest artifact for platform '{}', arch '{}', and channel '{}'",
        .platform.as_str(),
        .arch.as_str(),
        .channel.as_str()
    )]
    DuplicateArtifact {
        platform: UpgradePlatform,
        arch: UpgradeArchitecture,
        channel: UpgradeChannel,
    },
    #[error("upgrade manifest artifacts must be strictly sorted by platform, arch, and channel")]
    UnsortedArtifacts,

    #[error("invalid upgrade manifest artifact {index}: {error}")]
    InvalidArtifact {
        index: usize,
        #[source]
        error: serde_json::Error,
    },
    #[error(
        "upgrade manifest artifact {index} channel '{}' is not part of the v1 manifest schema",
        .channel.as_str()
    )]
    ChannelAfterV1 {
        index: usize,
        channel: UpgradeChannel,
    },
    #[error("upgrade manifest artifact {index} asset_name must not be empty")]
    EmptyAssetName { index: usize },
    #[error("upgrade manifest artifact {index} has an invalid URL: {error}")]
    InvalidUrl {
        index: usize,
        #[source]
        error: url::ParseError,
    },
    #[error("upgrade manifest artifact {index} URL must use https")]
    UrlNotHttps { index: usize },
    #[error("upgrade manifest artifact {index} URL must start with '{expected}'")]
    UrlPrefix { index: usize, expected: String },
    #[error("upgrade manifest artifact {index} URL must end with its asset_name")]
    UrlSuffix { index: usize },
    #[error("upgrade manifest artifact {index} blake3 must be 64 lowercase hexadecimal characters")]
    MalformedHash { index: usize },
    #[error("upgrade manifest MSI artifact {index} must have no members")]
    MsiWithMembers { index: usize },
    #[error(
        "upgrade manifest artifact {index} channel and archive must both be MSI or both be non-MSI"
    )]
    ChannelArchiveMismatch { index: usize },
    #[error("upgrade manifest portable artifact {index} must have at least one member")]
    NoMembers { index: usize },

    #[error("upgrade manifest artifact {index} has duplicate member path '{path}'")]
    DuplicateMember { index: usize, path: String },
    #[error("upgrade manifest artifact {index} members must be sorted by path")]
    UnsortedMembers { index: usize },
    #[error("upgrade manifest artifact {index} member path must not be empty")]
    EmptyMemberPath { index: usize },
    #[error("upgrade manifest artifact {index} member path must be relative: '{path}'")]
    AbsoluteMemberPath { index: usize, path: String },
    #[error("upgrade manifest artifact {index} member path must not contain backslashes: '{path}'")]
    MemberPathBackslash { index: usize, path: String },
    #[error("upgrade manifest artifact {index} member path must not contain '..': '{path}'")]
    MemberPathParent { index: usize, path: String },
}

/// Why a downloaded upgrade archive was refused.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveFault {
    #[error("invalid upgrade archive: {0}")]
    Invalid(#[source] io::Error),
    #[error("upgrade archive member '{member}' is not a regular file")]
    NotRegularFile { member: String },
    #[error("upgrade archive has duplicate member '{member}'")]
    DuplicateMember { member: String },
    #[error("upgrade archive members do not exactly match the signed manifest")]
    MemberSetMismatch,
    #[error("unexpected upgrade archive member '{member}'")]
    UnexpectedMember { member: String },
    #[error("invalid upgrade archive member '{member}'")]
    InvalidMember { member: String },
    #[error("upgrade archive contains an absolute member path")]
    AbsolutePath,
    #[error("upgrade archive contains an unsafe member path")]
    UnsafePath,
    #[error("upgrade archive contains an empty member path")]
    EmptyPath,
    #[error("upgrade archive does not identify a unique replacement executable")]
    NoUniqueExecutable,
    #[error("upgrade archive does not contain required Windows executable '{filename}'")]
    MissingWindowsExecutable { filename: &'static str },
    #[error("the upgrade archive did not contain '{name}'")]
    MissingBundle { name: String },
}

/// Why an upgrade helper plan was refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HelperPlanFault {
    #[error("unsupported upgrade helper plan schema '{schema}'")]
    UnsupportedSchema { schema: String },
    #[error("upgrade helper plan contains an empty required path or version")]
    EmptyRequiredField,
    #[error("upgrade helper plan has an unsafe backup suffix")]
    UnsafeBackupSuffix,
    #[error("tray-owned upgrade helper plan requires a tray shutdown program")]
    NoTrayShutdownProgram,
    #[error("portable upgrade helper plan requires staged_dir")]
    NoStagedDirectory,
    #[error("portable upgrade helper plan requires exactly two replacements and no MSI")]
    PortableShape,
    #[error("portable upgrade helper plan has a replacement outside its declared directories")]
    ReplacementOutsideDirectories,
    #[error("portable upgrade helper plan has an invalid replacement name")]
    InvalidReplacementName,
    #[error("portable upgrade helper plan must replace {server} and {tray}")]
    UnexpectedReplacements {
        server: &'static str,
        tray: &'static str,
    },
    #[error("MSI upgrade helper plan must not contain staged replacements")]
    MsiWithReplacements,
    #[error("MSI upgrade helper plan requires msi_path")]
    NoInstallerPath,
}

/// Why an upgrade step that touches the network or the disk failed.
#[derive(Debug, thiserror::Error)]
pub enum RepositoryFault {
    #[error("failed to build upgrade HTTP client: {0}")]
    BuildHttpClient(#[source] reqwest::Error),
    #[error("invalid release URL base: {0}")]
    InvalidReleaseUrlBase(#[source] url::ParseError),
    #[error("release URL base cannot accept path segments")]
    ReleaseUrlBaseWithoutPath,
    #[error("failed to fetch {file}: {error}")]
    Fetch {
        file: UpgradeManifestFile,
        #[source]
        error: reqwest::Error,
    },
    #[error("failed to read {file}: {error}")]
    ReadFetched {
        file: UpgradeManifestFile,
        #[source]
        error: reqwest::Error,
    },
    #[error("failed to download upgrade artifact: {0}")]
    DownloadArtifact(#[source] reqwest::Error),
    #[error("failed to read upgrade artifact response: {0}")]
    ReadArtifactResponse(#[source] reqwest::Error),

    #[error("failed to create upgrade staging file: {0}")]
    CreateStagingFile(#[source] io::Error),
    #[error("failed to write upgrade staging file: {0}")]
    WriteStagingFile(#[source] io::Error),
    #[error("failed to flush upgrade staging file: {0}")]
    FlushStagingFile(#[source] io::Error),
    #[error("failed to open upgrade artifact: {0}")]
    OpenArtifact(#[source] io::Error),
    #[error("failed to read upgrade artifact: {0}")]
    ReadArtifact(#[source] io::Error),
    #[error("failed to open upgrade archive: {0}")]
    OpenArchive(#[source] io::Error),
    #[error("failed to create extracted upgrade directory: {0}")]
    CreateExtractedDirectory(#[source] io::Error),
    #[error("failed to set extracted upgrade permissions: {0}")]
    SetExtractedPermissions(#[source] io::Error),
    #[error("failed to create upgrade staging directory: {0}")]
    CreateStagingDirectory(#[source] io::Error),
    #[error("failed to protect upgrade staging directory: {0}")]
    ProtectStagingDirectory(#[source] io::Error),

    #[error("failed to resolve the running executable path")]
    ResolveExecutable,
    #[error("failed to stat upgraded executable: {0}")]
    StatUpgradedExecutable(#[source] io::Error),
    #[error("failed to stage replacement executable: {0}")]
    StageReplacement(#[source] io::Error),
    #[error("failed to retain current executable backup: {0}")]
    RetainExecutable(#[source] io::Error),
    #[error("failed to replace application executable: {0}; the previous executable was restored")]
    ReplaceExecutable(#[source] io::Error),
    #[error(
        "failed to replace application executable: {error}; failed to restore the previous executable from '{}': {rollback_error}",
        .backup_path.display()
    )]
    ReplaceExecutableNotRestored {
        #[source]
        error: io::Error,
        backup_path: PathBuf,
        rollback_error: io::Error,
    },

    #[error("failed to run codesign on the staged bundle: {0}")]
    RunCodesign(#[source] io::Error),
    #[error("failed to retain current application bundle backup: {0}")]
    RetainBundle(#[source] io::Error),
    #[error("failed to replace the application bundle: {0}; the previous bundle was restored")]
    ReplaceBundle(#[source] io::Error),
    #[error(
        "failed to replace the application bundle: {error}; failed to restore the previous bundle from '{}': {rollback_error}",
        .backup_path.display()
    )]
    ReplaceBundleNotRestored {
        #[source]
        error: io::Error,
        backup_path: PathBuf,
        rollback_error: io::Error,
    },
    /// A step after the promotion failed, and the promotion was undone as far
    /// as `outcome` says.
    #[error(
        "application upgrade failed after the {replaced} was replaced: {error}; {}",
        .outcome.describe(.replaced)
    )]
    FailedAfterPromotion {
        replaced: PromotedInstall,
        #[source]
        error: Box<Error>,
        outcome: RollbackOutcome,
    },
    #[error("failed to inspect application upgrade directory '{}': {error}", .path.display())]
    InspectUpgradeDirectory {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("failed to remove application upgrade directory '{}': {error}", .path.display())]
    RemoveUpgradeDirectory {
        path: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("application upgrade journal path has no parent directory")]
    JournalHasNoParent,
    #[error("failed to create application upgrade journal directory: {0}")]
    CreateJournalDirectory(#[source] io::Error),
    #[error("failed to encode application upgrade journal: {0}")]
    EncodeJournal(#[source] serde_json::Error),
    #[error("failed to create application upgrade journal: {0}")]
    CreateJournal(#[source] io::Error),
    #[error("failed to write application upgrade journal: {0}")]
    WriteJournal(#[source] io::Error),
    #[error("failed to flush application upgrade journal: {0}")]
    FlushJournal(#[source] io::Error),
    #[error("failed to protect application upgrade journal: {0}")]
    ProtectJournal(#[source] io::Error),
    #[error("failed to activate application upgrade journal: {0}")]
    ActivateJournal(#[source] io::Error),
    #[error("failed to read application upgrade journal: {0}")]
    ReadJournal(#[source] io::Error),
    #[error("failed to remove application upgrade file '{}': {error}", .path.display())]
    RemoveFile {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("failed to remove application upgrade staging directory '{}': {error}", .path.display())]
    RemoveStagingDirectory {
        path: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("application upgrade helper plan path has no parent directory")]
    HelperPlanHasNoParent,
    #[error("failed to create application upgrade helper directory: {0}")]
    CreateHelperDirectory(#[source] io::Error),
    #[error("failed to encode application upgrade helper plan: {0}")]
    EncodeHelperPlan(#[source] serde_json::Error),
    #[error("failed to write application upgrade helper plan: {0}")]
    WriteHelperPlan(#[source] io::Error),
    #[error("failed to activate application upgrade helper plan: {0}")]
    ActivateHelperPlan(#[source] io::Error),
    #[error("failed to resolve upgrade helper source executable: {0}")]
    ResolveHelperSource(#[source] io::Error),
    #[error("failed to copy temporary upgrade helper: {0}")]
    CopyHelper(#[source] io::Error),
    #[error("failed to spawn temporary upgrade helper: {0}")]
    SpawnHelper(#[source] io::Error),
}

/// What an operation needed and did not find.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NotFoundFault {
    #[error("application upgrade journal '{}' was not found", .path.display())]
    Journal { path: PathBuf },
}

/// A manifest file fetched from a release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeManifestFile {
    Manifest,
    ManifestSignature,
    ManifestV2,
    ManifestV2Signature,
}

impl fmt::Display for UpgradeManifestFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Manifest => "upgrade manifest",
            Self::ManifestSignature => "upgrade manifest signature bundle",
            Self::ManifestV2 => "v2 upgrade manifest",
            Self::ManifestV2Signature => "v2 upgrade manifest signature bundle",
        })
    }
}

/// What a completed promotion replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PromotedInstall {
    Executable,
    AppBundle,
}

impl fmt::Display for PromotedInstall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Executable => "executable",
            Self::AppBundle => "application bundle",
        })
    }
}

/// How far undoing a completed promotion got.
#[derive(Debug)]
pub enum RollbackOutcome {
    /// The previous install is back and the journal is gone.
    Restored,
    /// The previous install is back; the journal could not be removed.
    RestoredJournalLeft { error: Box<Error> },
    /// The previous install is still at `backup_path`; the journal was kept.
    NotRestored {
        backup_path: PathBuf,
        error: io::Error,
    },
}

impl RollbackOutcome {
    fn describe(&self, replaced: &PromotedInstall) -> String {
        match self {
            Self::Restored => format!("the previous {replaced} was restored"),
            Self::RestoredJournalLeft { error } => format!(
                "the previous {replaced} was restored; the application upgrade journal could not be removed: {error}"
            ),
            Self::NotRestored { backup_path, error } => format!(
                "the previous {replaced} could not be restored from '{}': {error}; the recovery journal was retained",
                backup_path.display()
            ),
        }
    }
}

/// Why the temporary Windows upgrade helper failed.
///
/// The message is what the helper stores in the journal's `helper_error`.
#[derive(Debug, thiserror::Error)]
pub enum HelperFault {
    #[error("--upgrade-helper requires a plan path")]
    NoPlanPath,
    #[error("--upgrade-helper accepts exactly one plan path")]
    ExtraArguments,
    #[error("--upgrade-helper is only available on Windows")]
    UnsupportedPlatform,
    #[error("failed to read application upgrade helper plan: {0}")]
    ReadPlan(#[source] io::Error),
    #[error("invalid application upgrade helper plan: {0}")]
    DecodePlan(#[source] serde_json::Error),
    #[error(transparent)]
    InvalidPlan(#[from] HelperPlanFault),

    #[error("tray-owned helper plan has no shutdown program")]
    NoTrayShutdownProgram,
    #[error("failed to invoke tray shutdown: {0}")]
    InvokeTrayShutdown(#[source] io::Error),
    #[error("tray shutdown exited with {0}")]
    TrayShutdownFailed(std::process::ExitStatus),
    #[error(
        "{product} processes {process_ids:?} in {} are still running after being asked to exit and terminated",
        .install_dir.display()
    )]
    ProcessesStillRunning {
        product: &'static str,
        process_ids: Vec<u32>,
        install_dir: PathBuf,
    },
    #[error("timed out waiting for process {process_id} to exit before upgrading")]
    ProcessExitTimedOut { process_id: u32 },
    #[error("failed to wait for process {process_id} (win32 error {win32_error})")]
    OpenProcess { process_id: u32, win32_error: u32 },
    #[error(
        "failed to wait for process {process_id} (wait status {status}, win32 error {win32_error})"
    )]
    WaitForProcess {
        process_id: u32,
        status: u32,
        win32_error: u32,
    },

    #[error("{cause}: {}", .path.display())]
    WriteProbe {
        #[source]
        cause: WriteProbeFault,
        path: PathBuf,
    },
    #[error("timed out waiting for installed executables to be released: {}", .path.display())]
    FileReleaseTimedOut { path: PathBuf },
    #[error("failed to retain installed executable backup: {0}")]
    RetainBackup(#[source] io::Error),
    #[error("failed to install staged executable: {0}")]
    InstallStaged(#[source] io::Error),
    #[error("rollback failed: {}", join_renames(.0))]
    Rollback(Vec<FailedRename>),

    #[error("MSI helper plan has no installer path")]
    NoInstallerPath,
    #[error("failed to read MSI installer exit code")]
    ReadInstallerExitCode,
    #[error(transparent)]
    Installer(#[from] InstallerFault),
    #[error("failed to update application upgrade journal: {0}")]
    UpdateJournal(#[source] Box<Error>),
    #[error(
        "failed to relaunch application after upgrade helper: failed to relaunch application owner: {0}"
    )]
    Relaunch(#[source] io::Error),
}

/// Why the Windows installer did not install the upgrade.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InstallerFault {
    #[error("elevation was declined")]
    ElevationDeclined,
    #[error("failed to launch elevated installer (win32 error {win32_error})")]
    Launch { win32_error: u32 },
    /// The installer ran and reported a failure, in `log_path` when it kept a
    /// log.
    #[error("installer exit code {code}{}", log_suffix(.log_path))]
    ExitCode {
        code: u32,
        log_path: Option<PathBuf>,
    },
}

/// Why an installed executable can never be written by the helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WriteProbeFault {
    #[error("no write permission for installed executables")]
    PermissionDenied,
}

/// One rename of a rollback that failed.
#[derive(Debug, thiserror::Error)]
#[error("{} -> {}: {error}", .from.display(), .to.display())]
pub struct FailedRename {
    pub from: PathBuf,
    pub to: PathBuf,
    #[source]
    pub error: io::Error,
}

fn join_renames(failed: &[FailedRename]) -> String {
    failed
        .iter()
        .map(FailedRename::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

fn log_suffix(log_path: &Option<PathBuf>) -> String {
    log_path.as_ref().map_or_else(String::new, |log_path| {
        format!("; installer log: {}", log_path.display())
    })
}

impl From<ManifestFault> for Error {
    fn from(fault: ManifestFault) -> Self {
        Self::Validation(fault.into())
    }
}

impl From<ArchiveFault> for Error {
    fn from(fault: ArchiveFault) -> Self {
        Self::Validation(fault.into())
    }
}

impl From<HelperPlanFault> for Error {
    fn from(fault: HelperPlanFault) -> Self {
        Self::Validation(fault.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_error() -> io::Error {
        io::Error::other("denied")
    }

    /// These messages are stored in the journal and shown to the operator.
    #[test]
    fn helper_faults_keep_the_messages_the_journal_stores() {
        for (fault, text) in [
            (
                HelperFault::from(InstallerFault::ElevationDeclined),
                "elevation was declined",
            ),
            (
                InstallerFault::ExitCode {
                    code: 1603,
                    log_path: None,
                }
                .into(),
                "installer exit code 1603",
            ),
            (
                InstallerFault::Launch { win32_error: 2 }.into(),
                "failed to launch elevated installer (win32 error 2)",
            ),
            (
                HelperFault::ProcessesStillRunning {
                    product: "ExampleApp",
                    process_ids: vec![4, 8],
                    install_dir: PathBuf::from("C:/ExampleApp"),
                },
                "ExampleApp processes [4, 8] in C:/ExampleApp are still running after being asked to exit and terminated",
            ),
            (
                HelperFault::WriteProbe {
                    cause: WriteProbeFault::PermissionDenied,
                    path: PathBuf::from("C:/ExampleApp/exampleapp.exe"),
                },
                "no write permission for installed executables: C:/ExampleApp/exampleapp.exe",
            ),
            (
                HelperFault::Rollback(vec![
                    FailedRename {
                        from: PathBuf::from("a"),
                        to: PathBuf::from("b"),
                        error: io_error(),
                    },
                    FailedRename {
                        from: PathBuf::from("c"),
                        to: PathBuf::from("d"),
                        error: io_error(),
                    },
                ]),
                "rollback failed: a -> b: denied; c -> d: denied",
            ),
            (
                HelperFault::Relaunch(io_error()),
                "failed to relaunch application after upgrade helper: failed to relaunch application owner: denied",
            ),
        ] {
            assert_eq!(fault.to_string(), text);
        }
    }

    #[test]
    fn an_undone_promotion_says_how_far_the_rollback_got() {
        let message = |replaced, outcome| {
            Error::from(RepositoryFault::FailedAfterPromotion {
                replaced,
                error: Box::new(Error::host(io::Error::other("no journal"))),
                outcome,
            })
            .to_string()
        };
        assert_eq!(
            message(PromotedInstall::Executable, RollbackOutcome::Restored),
            "repository: application upgrade failed after the executable was replaced: no journal; the previous executable was restored"
        );
        assert_eq!(
            message(
                PromotedInstall::AppBundle,
                RollbackOutcome::RestoredJournalLeft {
                    error: Box::new(Error::host(io_error())),
                }
            ),
            "repository: application upgrade failed after the application bundle was replaced: no journal; the previous application bundle was restored; the application upgrade journal could not be removed: denied"
        );
        assert_eq!(
            message(
                PromotedInstall::Executable,
                RollbackOutcome::NotRestored {
                    backup_path: PathBuf::from("/opt/app.old"),
                    error: io_error(),
                }
            ),
            "repository: application upgrade failed after the executable was replaced: no journal; the previous executable could not be restored from '/opt/app.old': denied; the recovery journal was retained"
        );
    }
}
