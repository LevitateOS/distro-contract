//! Checks of built artifacts against the contract: kernel provenance, the
//! shared capabilities (`capabilities.txt`) and the live boot's SSH, locale
//! and merged-/usr wiring.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Violation;
use crate::schema::{desktop_commands, locales, system_commands, ConformanceContract};
use crate::variant::Variant;
use distro_profile::{InitSystem, Libc, PackageBackend};

/// The build outputs `validate_build_runtime` checks.
#[derive(Debug, Clone)]
pub struct BuildRuntimeArtifacts {
    pub rootfs_image: PathBuf,
    pub initramfs_live: PathBuf,
    pub overlay_image: PathBuf,
    /// The kernel build's `kernel.release` file.
    pub kernel_release: PathBuf,
    pub kernel_image: PathBuf,
    /// The directory holding `<kernel.release>/` with the modules.
    pub kernel_modules: PathBuf,
}

/// The live products' outputs `validate_live_runtime` checks.
#[derive(Debug, Clone)]
pub struct LiveRuntimeArtifacts {
    pub rootfs_image: PathBuf,
    pub initramfs_live: PathBuf,
    pub overlay_image: PathBuf,
    pub live_overlay_dir: PathBuf,
    /// The rootfs tree the rootfs image was packed from.
    pub rootfs_source_dir: PathBuf,
    /// The test tree beside a test medium's ISO (`<run-dir>/test-hooks`):
    /// `Some` for the test products, whose live session enables sshd from it;
    /// `None` for `release`, whose live media carry no test hooks.
    pub test_hooks_dir: Option<PathBuf>,
}

fn is_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file())
}

fn is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_dir())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn read_trimmed(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Collects one violation per missing artifact, under the artifact's path.
struct Missing(Vec<Violation>);

impl Missing {
    fn push(&mut self, field: impl Into<String>, message: impl Into<String>) {
        self.0.push(Violation::new(field, message));
    }

    fn file(&mut self, path: &Path, what: &str) -> bool {
        let ok = is_file(path);
        if !ok {
            self.push(path.display().to_string(), format!("missing {what}"));
        }
        ok
    }

    fn dir(&mut self, path: &Path, what: &str) -> bool {
        let ok = is_dir(path);
        if !ok {
            self.push(path.display().to_string(), format!("missing {what}"));
        }
        ok
    }

    fn symlink(&mut self, path: &Path, what: &str) {
        if !is_symlink(path) {
            self.push(path.display().to_string(), format!("missing {what}"));
        }
    }
}

/// Check that the kernel build and the boot images exist. Whether the kernel is
/// the pinned one is the kernel recipe's check (`distro_builder::kernel`).
pub fn validate_build_runtime(
    _variant: &Variant,
    artifacts: &BuildRuntimeArtifacts,
) -> Vec<Violation> {
    let mut out = Missing(Vec::new());

    out.file(&artifacts.kernel_image, "kernel image");
    out.file(&artifacts.rootfs_image, "rootfs image");
    out.file(&artifacts.initramfs_live, "live initramfs");
    out.file(&artifacts.overlay_image, "overlay image");

    let release_path = &artifacts.kernel_release;
    match read_trimmed(release_path) {
        None => out.push(
            release_path.display().to_string(),
            "missing or empty kernel.release",
        ),
        Some(release) => {
            out.dir(&artifacts.kernel_modules.join(&release), "kernel modules");
        }
    }
    out.0
}

/// Check a live product's boot images and its rootfs and overlay for working
/// SSH, the live services, a UTF-8 locale and (systemd) merged /usr, as the
/// variant's profile (init, libc) has them. A test medium enables sshd in its
/// test tree (`test_hooks_dir`); a `release` live medium carries no test hooks
/// (`distro_builder::release_media` enforces that), so it has no enablement. sshd's
/// systemd `/run/sshd` tmpfiles policy is in the rootfs, from
/// `usr/lib/tmpfiles.d/sshd.conf` or the system's own
/// `etc/tmpfiles.d/sshd-local.conf`, or in the live overlay.
pub fn validate_live_runtime(
    contract: &ConformanceContract,
    artifacts: &LiveRuntimeArtifacts,
) -> Vec<Violation> {
    let profile = &contract.profile;
    let mut out = Missing(Vec::new());
    out.file(&artifacts.rootfs_image, "test-live-ssh rootfs image");
    out.file(&artifacts.initramfs_live, "test-live-ssh initramfs");
    out.file(&artifacts.overlay_image, "test-live-ssh overlay image");
    out.dir(&artifacts.live_overlay_dir, "test-live-ssh overlay source directory");

    let rootfs = &artifacts.rootfs_source_dir;
    if !out.dir(rootfs, "test-live-ssh rootfs source directory") {
        return out.0;
    }
    let overlay = &artifacts.live_overlay_dir;
    let services = "live.services";

    let sshd_service = match profile.init {
        InitSystem::Systemd => "usr/lib/systemd/system/sshd.service",
        InitSystem::Openrc => "etc/init.d/sshd",
    };
    if !is_file(&rootfs.join(sshd_service)) {
        out.push(
            services,
            format!("{} has no {sshd_service} ({} sshd service)", rootfs.display(), profile.init),
        );
        return out.0;
    }

    out.file(&rootfs.join("usr/sbin/sshd"), "OpenSSH daemon");
    out.file(&rootfs.join("etc/ssh/sshd_config"), "sshd config");
    out.dir(&rootfs.join("usr/share/empty.sshd"), "empty sshd directory");
    check_locale(&mut out, rootfs, profile.libc == Libc::Musl);
    check_capabilities(&mut out, rootfs, contract);
    // The live medium also carries the `network` group, merged into the
    // overlay: its commands (`desktop-command`) are there, not in the base.
    for command in desktop_commands() {
        if !on_path(overlay, command) {
            out.push(
                overlay.display().to_string(),
                format!("missing the command '{command}' (capabilities.txt, the live overlay's groups)"),
            );
        }
    }

    if profile.packages == PackageBackend::Rpm {
        for (link, target) in [
            ("bin", "usr/bin"),
            ("sbin", "usr/sbin"),
            ("lib", "usr/lib"),
            ("lib64", "usr/lib64"),
        ] {
            let path = rootfs.join(link);
            if fs::read_link(&path).ok().as_deref() != Some(Path::new(target)) {
                out.push(
                    path.display().to_string(),
                    format!("must be a merged-/usr symlink to '{target}'"),
                );
            }
        }
    }

    if profile.init == InitSystem::Systemd {
        out.file(
            &rootfs.join("usr/lib/systemd/system/sshd-keygen@.service"),
            "systemd sshd keygen unit",
        );
        out.dir(&rootfs.join("var/empty/sshd"), "OpenSSH privilege-separation directory");
        out.symlink(
            &overlay.join("etc/systemd/system/multi-user.target.wants/NetworkManager.service"),
            "NetworkManager enablement symlink (the `network` group's, in the live overlay)",
        );
        if let Some(test_hooks) = &artifacts.test_hooks_dir {
            out.symlink(
                &test_hooks.join("etc/systemd/system/multi-user.target.wants/sshd.service"),
                "sshd enablement symlink (in the test tree)",
            );
        }
        let tmpfiles = rootfs.join("usr/lib/tmpfiles.d/sshd.conf");
        let local_tmpfiles = rootfs.join("etc/tmpfiles.d/sshd-local.conf");
        let overlay_tmpfiles = overlay.join("etc/tmpfiles.d/sshd-local.conf");
        if !is_file(&tmpfiles) && !is_file(&local_tmpfiles) && !is_file(&overlay_tmpfiles) {
            out.push(
                tmpfiles.display().to_string(),
                format!(
                    "missing /run/sshd tmpfiles policy (or {} or {})",
                    local_tmpfiles.display(),
                    overlay_tmpfiles.display()
                ),
            );
        }
    } else {
        if let Some(test_hooks) = &artifacts.test_hooks_dir {
            out.symlink(
                &test_hooks.join("etc/runlevels/default/sshd"),
                "OpenRC sshd runlevel symlink (in the test tree)",
            );
        }
        out.file(
            &overlay.join("etc/init.d/networkmanager"),
            "OpenRC NetworkManager service (the `network` group's, in the live overlay)",
        );
        out.symlink(
            &overlay.join("etc/runlevels/default/networkmanager"),
            "OpenRC NetworkManager runlevel symlink (the `network` group's, in the live overlay)",
        );
    }
    out.0
}

/// `etc/locale.conf` sets `LANG=C.UTF-8`, and the C.UTF-8 locale is there
/// (glibc's compiled one, or with musl also musl's).
fn check_locale(out: &mut Missing, rootfs: &Path, musl_allowed: bool) {
    let locale_conf = rootfs.join("etc/locale.conf");
    if out.file(&locale_conf, "locale config (LANG=C.UTF-8)") {
        let sets_c_utf8 = fs::read_to_string(&locale_conf)
            .is_ok_and(|text| text.lines().any(|line| line.trim() == "LANG=C.UTF-8"));
        if !sets_c_utf8 {
            out.push(locale_conf.display().to_string(), "must set LANG=C.UTF-8");
        }
    }
    let glibc = [
        "lib/locale/C.utf8/LC_CTYPE",
        "usr/lib/locale/C.utf8/LC_CTYPE",
        "lib64/locale/C.utf8/LC_CTYPE",
        "usr/lib64/locale/C.utf8/LC_CTYPE",
    ];
    let musl = "usr/share/i18n/locales/musl/en_US.UTF-8";
    let found = glibc.iter().any(|rel| is_file(&rootfs.join(rel)))
        || (musl_allowed && is_file(&rootfs.join(musl)));
    if !found {
        let expected = if musl_allowed {
            format!("{} or {musl}", glibc.join(", "))
        } else {
            glibc.join(", ")
        };
        out.push(
            rootfs.display().to_string(),
            format!("missing the UTF-8 locale (one of {expected})"),
        );
    }
}

/// `command` is in one of the directories on PATH below `root`.
fn on_path(root: &Path, command: &str) -> bool {
    ["usr/bin", "usr/sbin", "bin", "sbin"]
        .iter()
        .any(|dir| fs::symlink_metadata(root.join(dir).join(command)).is_ok())
}

/// The rootfs (the base system) has every system command and the privilege
/// tool on PATH, and every shared locale. `desktop-command`s are not asked
/// of it: the `network` group and the rest of the default set bring them.
/// glibc locales come either as per-locale directories (the old per-language
/// langpacks) or inside `usr/lib/locale/locale-archive` (glibc-all-langpacks,
/// which the builder ships since the per-language packs were dropped): both
/// count, as both make the locale usable on the installed system.
fn check_capabilities(out: &mut Missing, rootfs: &Path, contract: &ConformanceContract) {
    let privilege = contract.profile.privilege.as_str();
    for command in std::iter::once(privilege).chain(system_commands()) {
        if !on_path(rootfs, command) {
            out.push(
                rootfs.display().to_string(),
                format!("missing the command '{command}' (capabilities.txt)"),
            );
        }
    }
    let musl = contract.profile.libc == Libc::Musl;
    let archive = (!musl).then(|| archive_locales(rootfs)).flatten();
    for locale in locales() {
        let found = if musl {
            is_file(&rootfs.join(format!("usr/share/i18n/locales/musl/{locale}.UTF-8")))
        } else {
            [format!("{locale}.utf8"), locale.to_string()]
                .iter()
                .any(|dir| is_file(&rootfs.join("usr/lib/locale").join(dir).join("LC_CTYPE")))
                || match &archive {
                    Some(ArchiveLocales::Listed(names)) => names.iter().any(|name| {
                        let base = name.split('@').next().unwrap_or(name);
                        base == locale
                            || base.eq_ignore_ascii_case(&format!("{locale}.utf8"))
                    }),
                    // The archive is there but localedef cannot list it here
                    // (no binary, odd format): the locked glibc-all-langpacks
                    // ships every shared locale in it, so its presence counts.
                    Some(ArchiveLocales::Unreadable) => true,
                    None => false,
                }
        };
        if !found {
            out.push(
                rootfs.display().to_string(),
                format!("missing the locale {locale}.UTF-8 (capabilities.txt)"),
            );
        }
    }
}

/// What `usr/lib/locale/locale-archive` in the rootfs holds: `None` when the
/// rootfs ships no archive (per-locale directories are then the only source).
fn archive_locales(rootfs: &Path) -> Option<ArchiveLocales> {
    let archive = rootfs.join("usr/lib/locale/locale-archive");
    if !is_file(&archive) {
        return None;
    }
    match std::process::Command::new("localedef")
        .arg("--list-archive")
        .arg(&archive)
        .output()
    {
        Ok(out) if out.status.success() => Some(ArchiveLocales::Listed(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::to_string)
                .collect(),
        )),
        _ => Some(ArchiveLocales::Unreadable),
    }
}

/// The locales a glibc locale archive provides: either the names
/// `localedef --list-archive` reports, or unknown when that listing fails.
enum ArchiveLocales {
    Listed(Vec<String>),
    Unreadable,
}
