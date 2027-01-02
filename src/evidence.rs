//! Collecting the live evidence the installation classifier runs on.
//!
//! Everything here observes the running process and its environment; the
//! judgements themselves live in [`crate::installation`], which is pure and
//! therefore testable without touching a real installation.

use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ProductDescriptor;
use crate::installation::{
    DistributionPackage, InstallationAssessment, InstallationEvidence, InstallationOs,
    WindowsDistributionOwner, classify_installation, is_app_translocated, macos_app_bundle_path,
};

static WRITABILITY_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn collect_installation_assessment(product: &ProductDescriptor) -> InstallationAssessment {
    let executable_path = env::current_exe().ok().map(canonical_executable_path);
    let (windows_distribution_owner, windows_legacy_msi_registry_key_exists) =
        windows_registry_evidence(product);

    // The bundle is replaced by renaming it inside its parent directory, so the
    // parent is what has to be writable — and a read-only filesystem is named
    // separately, because "drag Scryer to Applications" and "fix these
    // permissions" are different instructions to the person reading them.
    let bundle_probe = executable_path
        .as_deref()
        .and_then(macos_app_bundle_path)
        .map(|bundle| {
            (
                is_app_translocated(bundle),
                bundle.parent().map_or(DirectoryProbe::Denied, |parent| {
                    probe_directory(product, parent)
                }),
            )
        });

    let evidence = InstallationEvidence {
        disable_self_upgrade: env_marker_enabled(product.disable_self_upgrade_env),
        macos_app_bundle_parent_writable: bundle_probe
            .is_some_and(|(_, probe)| probe == DirectoryProbe::Writable),
        macos_app_translocated: bundle_probe.is_some_and(|(translocated, _)| translocated),
        macos_bundle_volume_read_only: bundle_probe
            .is_some_and(|(_, probe)| probe == DirectoryProbe::ReadOnlyFilesystem),
        package: env::var(product.package_env)
            .ok()
            .map(|marker| DistributionPackage::from_marker(&marker)),
        executable_dir_writable: executable_dir_writable(product, executable_path.as_deref()),
        docker_env_present: Path::new("/.dockerenv").exists(),
        os: current_os(),
        windows_session_zero: windows_session_zero(),
        windows_task_scheduler_parent: windows_task_scheduler_parent(),
        windows_executable_under_program_files: executable_under_program_files(
            executable_path.as_deref(),
        ),
        windows_distribution_owner,
        windows_legacy_msi_registry_key_exists,
        tray_supervised: env_marker_enabled(product.tray_supervised_env),
        executable_path,
    };

    classify_installation(&evidence)
}

/// Resolve the executable through symlinks, keeping the raw path if it cannot.
///
/// Package managers install behind symlink farms: Homebrew links
/// `/usr/local/opt/<product>/bin/<product>` and
/// `/home/linuxbrew/.linuxbrew/bin/<product>` into a Cellar, and only the
/// resolved path shows the layout. Both the classifier and the recorded evidence
/// use the same resolved path so later comparisons against the running
/// executable cannot disagree.
fn canonical_executable_path(path: PathBuf) -> PathBuf {
    fs::canonicalize(&path).unwrap_or(path)
}

/// Whether an on/off environment marker is set to an "on" value.
fn env_marker_enabled(name: &str) -> bool {
    env::var(name).is_ok_and(|value| marker_enabled(&value))
}

fn marker_enabled(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true")
}

/// The operating-system family this build runs on.
pub(crate) fn current_os() -> InstallationOs {
    match env::consts::OS {
        "windows" => InstallationOs::Windows,
        "macos" => InstallationOs::Macos,
        "linux" => InstallationOs::Linux,
        _ => InstallationOs::Other,
    }
}

fn executable_dir_writable(product: &ProductDescriptor, executable_path: Option<&Path>) -> bool {
    executable_path
        .and_then(Path::parent)
        .is_some_and(|directory| directory_writable(product, directory))
}

/// Whether `directory` accepts a create-and-delete probe.
///
/// A probe rather than a permission bit: only actually creating a file proves
/// the directory is writable through ACLs, read-only mounts and sandboxes alike.
fn directory_writable(product: &ProductDescriptor, directory: &Path) -> bool {
    probe_directory(product, directory) == DirectoryProbe::Writable
}

/// What a create-and-delete probe of a directory found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectoryProbe {
    /// A file was created and removed again.
    Writable,
    /// The filesystem itself is mounted read-only — a bundle still running
    /// from its distribution disk image sees exactly this.
    ReadOnlyFilesystem,
    /// Writable-looking filesystem, but this process may not write here.
    Denied,
}

fn probe_directory(product: &ProductDescriptor, directory: &Path) -> DirectoryProbe {
    let unique_suffix = format!(
        "{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos()),
        WRITABILITY_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed),
    );
    let probe_path = directory.join(format!("{}{unique_suffix}", product.write_probe_prefix));

    match OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_path)
    {
        Ok(_) => {
            if fs::remove_file(probe_path).is_ok() {
                DirectoryProbe::Writable
            } else {
                DirectoryProbe::Denied
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::ReadOnlyFilesystem => {
            DirectoryProbe::ReadOnlyFilesystem
        }
        Err(_) => DirectoryProbe::Denied,
    }
}

#[cfg(windows)]
fn windows_session_zero() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
    }

    let mut session_id = u32::MAX;
    // SAFETY: The process ID is valid and `session_id` points to writable memory.
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session_id) != 0 && session_id == 0 }
}

#[cfg(windows)]
fn windows_task_scheduler_parent() -> bool {
    use std::mem::size_of;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> isize;
        fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut processes = Vec::new();
    let mut entry = ProcessEntry32W {
        dw_size: size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0; 260],
    };
    // SAFETY: The snapshot handle is valid and `entry` is initialized with its size.
    let mut next = unsafe { Process32FirstW(snapshot, &mut entry) };
    while next != 0 {
        let name_end = entry
            .sz_exe_file
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.sz_exe_file.len());
        processes.push((
            entry.th32_process_id,
            entry.th32_parent_process_id,
            String::from_utf16_lossy(&entry.sz_exe_file[..name_end]),
        ));
        entry.dw_size = size_of::<ProcessEntry32W>() as u32;
        // SAFETY: The snapshot handle and entry buffer remain valid for iteration.
        next = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    // SAFETY: This function owns the snapshot handle returned above.
    unsafe { CloseHandle(snapshot) };

    let current = std::process::id();
    let parent = processes
        .iter()
        .find(|(process_id, _, _)| *process_id == current)
        .map(|(_, parent_process_id, _)| *parent_process_id);
    parent
        .and_then(|parent_process_id| {
            processes
                .iter()
                .find(|(process_id, _, _)| *process_id == parent_process_id)
        })
        .is_some_and(|(_, _, image)| is_windows_task_scheduler_parent_image(image))
}

#[cfg(not(windows))]
fn windows_task_scheduler_parent() -> bool {
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_task_scheduler_parent_image(image: &str) -> bool {
    matches!(
        image
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(image)
            .to_ascii_lowercase()
            .as_str(),
        "taskeng.exe" | "taskhost.exe" | "taskhostw.exe"
    )
}

#[cfg(not(windows))]
fn windows_session_zero() -> bool {
    false
}

#[cfg(windows)]
fn windows_registry_evidence(
    product: &ProductDescriptor,
) -> (Option<WindowsDistributionOwner>, bool) {
    use std::ptr;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW,
    };

    let mut key: HKEY = ptr::null_mut();
    let key_path = wide(product.windows_registry_key);
    // SAFETY: The registry path is nul-terminated and `key` points to writable memory.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if status != 0 {
        return (None, false);
    }

    let owner = registry_string_value(key, "DistributionOwner", REG_SZ)
        .map(|owner| WindowsDistributionOwner::from_registry(&owner));
    // SAFETY: This function owns the registry key returned by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };
    (owner, true)
}

#[cfg(not(windows))]
fn windows_registry_evidence(
    _product: &ProductDescriptor,
) -> (Option<WindowsDistributionOwner>, bool) {
    (None, false)
}

#[cfg(windows)]
fn registry_string_value(
    key: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
    expected_type: u32,
) -> Option<String> {
    use std::ptr;
    use windows_sys::Win32::System::Registry::RegQueryValueExW;

    let name = wide(name);
    let mut value_type = 0_u32;
    let mut byte_len = 0_u32;
    // SAFETY: The key and value name are valid; output pointers are writable.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if status != 0 || value_type != expected_type || byte_len == 0 {
        return None;
    }

    let mut value = vec![0_u16; (byte_len as usize).div_ceil(2)];
    // SAFETY: The buffer is allocated for the reported byte length and all pointers are valid.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            value.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    if status != 0 || value_type != expected_type {
        return None;
    }

    let terminator = value
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(value.len());
    Some(String::from_utf16_lossy(&value[..terminator]))
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn executable_under_program_files(executable_path: Option<&Path>) -> bool {
    let Some(executable_path) = executable_path else {
        return false;
    };
    ["ProgramFiles", "ProgramW6432"].into_iter().any(|name| {
        env::var_os(name).is_some_and(|program_files| {
            canonical_directory_contains(executable_path, Path::new(&program_files))
        })
    })
}

/// The executable is already canonical. Resolve the root as well so Windows
/// extended-length prefixes and directory junctions use the same representation.
#[cfg(any(windows, test))]
fn canonical_directory_contains(executable: &Path, directory: &Path) -> bool {
    let Ok(directory) = fs::canonicalize(directory) else {
        return false;
    };
    let executable = executable.to_string_lossy().to_ascii_lowercase();
    let directory = directory.to_string_lossy().to_ascii_lowercase();
    let directory = directory.trim_end_matches(['\\', '/']);
    executable == directory
        || executable
            .strip_prefix(directory)
            .is_some_and(|suffix| suffix.starts_with(['\\', '/']))
}

#[cfg(not(windows))]
fn executable_under_program_files(_executable_path: Option<&Path>) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_program_files_root_recognizes_legacy_msi_without_write_access() {
        use crate::installation::{EligibilityReason, InstallationKind, ManagementOwner};

        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("Program Files");
        let install = root.join("ExampleApp");
        fs::create_dir_all(&install).expect("create synthetic install");
        let binary = install.join("exampleapp.exe");
        fs::write(&binary, b"fixture").expect("write fixture");
        let executable = fs::canonicalize(binary).expect("canonical executable");
        // On Windows this executable has the extended-length prefix, while
        // the root passed to the production helper need not have it.
        let under_root = canonical_directory_contains(&executable, &root);
        assert!(under_root);
        assert!(canonical_directory_contains(&executable, &root.join(".")));
        let mut evidence = InstallationEvidence {
            executable_path: Some(executable),
            executable_dir_writable: false,
            os: InstallationOs::Windows,
            windows_legacy_msi_registry_key_exists: true,
            windows_executable_under_program_files: under_root,
            tray_supervised: true,
            ..Default::default()
        };
        let assessment = classify_installation(&evidence);
        assert_eq!(assessment.kind, InstallationKind::DirectMsi);
        assert_eq!(assessment.owner, ManagementOwner::InApp);
        assert_eq!(assessment.reason, EligibilityReason::Eligible);
        assert!(assessment.eligible);
        assert!(assessment.tray_supervised);

        evidence.windows_distribution_owner = Some(WindowsDistributionOwner::Winget);
        assert_eq!(
            classify_installation(&evidence).kind,
            InstallationKind::Winget
        );
        evidence.windows_session_zero = true;
        assert_eq!(
            classify_installation(&evidence).kind,
            InstallationKind::WindowsSupervised
        );
        evidence.windows_session_zero = false;
        evidence.windows_distribution_owner = None;
        evidence.windows_legacy_msi_registry_key_exists = false;
        assert!(!classify_installation(&evidence).eligible);
    }

    #[test]
    fn canonical_program_files_root_rejects_siblings_and_missing_roots() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("Program Files");
        let sibling = temp.path().join("Program Files Other");
        fs::create_dir_all(&root).expect("create root");
        fs::create_dir_all(&sibling).expect("create sibling");
        let binary = sibling.join("exampleapp.exe");
        fs::write(&binary, b"fixture").expect("write fixture");
        let executable = fs::canonicalize(binary).expect("canonical executable");
        assert!(!canonical_directory_contains(&executable, &root));
        assert!(!canonical_directory_contains(
            &executable,
            &root.join("missing")
        ));
    }

    #[test]
    fn only_one_and_true_switch_a_marker_on() {
        for on in ["1", "true", "TRUE", "True"] {
            assert!(marker_enabled(on), "{on}");
        }
        for off in ["", "0", "false", "yes", " 1", "true "] {
            assert!(!marker_enabled(off), "{off:?}");
        }
    }

    #[test]
    fn recognizes_task_scheduler_parent_images() {
        for image in [
            "taskeng.exe",
            "TASKHOST.EXE",
            "C:\\Windows\\System32\\taskhostw.exe",
        ] {
            assert!(is_windows_task_scheduler_parent_image(image));
        }
        for image in ["explorer.exe", "exampleapp-tray.exe", "taskhost-helper.exe"] {
            assert!(!is_windows_task_scheduler_parent_image(image));
        }
    }

    #[test]
    fn canonicalization_falls_back_to_the_raw_path() {
        let missing = PathBuf::from("/this/path/does/not/exist/exampleapp");
        assert_eq!(canonical_executable_path(missing.clone()), missing);
    }

    #[cfg(unix)]
    #[test]
    fn canonicalization_resolves_a_symlinked_executable() {
        let temp = tempfile::tempdir().expect("tempdir");
        let real_dir = temp.path().join("Cellar/exampleapp/0.18.22/bin");
        fs::create_dir_all(&real_dir).expect("create cellar directory");
        let real_path = real_dir.join("exampleapp");
        fs::write(&real_path, b"binary").expect("write executable");
        let link_dir = temp.path().join("opt/exampleapp/bin");
        fs::create_dir_all(&link_dir).expect("create link directory");
        let link_path = link_dir.join("exampleapp");
        std::os::unix::fs::symlink(&real_path, &link_path).expect("link executable");

        assert_eq!(
            canonical_executable_path(link_path),
            fs::canonicalize(&real_path).expect("canonical real path")
        );
    }
}
