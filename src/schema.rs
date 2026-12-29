//! The variant contract: these types are the shape of `distro/variants/<id>/distro.toml`.

use distro_profile::{Flavour, Profile};

use crate::registry::ProductId;
use serde::Deserialize;

/// The `schema_version` every `distro.toml` declares.
pub const CONTRACT_SCHEMA_VERSION: u32 = 13;

/// Identity metadata for a distro contract.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistroIdentity {
    pub os_name: String,
    pub os_id: String,
    /// `os_id` in capitals; derived when the contract loads (not in the file).
    #[serde(skip)]
    pub iso_label: String,
    /// The release's version name (`1.0`, `1.1`, ...), chosen by the owner per
    /// release; os-release `VERSION_ID` and the release manifest's `version`.
    pub os_version: String,
    /// The release's serial: a whole number from 1 that the owner raises by
    /// hand for every release and that never goes down. Installed systems
    /// compare serials, never version names (docs/release-engineering.md,
    /// section 2). The manifest's `serial`.
    pub release_serial: u64,
    /// The release notes' address (an https URL), the manifest's `notes`.
    pub release_notes: String,
    /// The OS's website (os-release `HOME_URL`, and the browser's homepage);
    /// an OS without one of its own leaves it out.
    #[serde(default)]
    pub home_url: Option<String>,
    /// Where to report a bug (os-release `BUG_REPORT_URL`); left out when the
    /// OS has no trackers of its own.
    #[serde(default)]
    pub bug_report_url: Option<String>,
    /// Where to find help with the OS (os-release `SUPPORT_URL`); left out
    /// when the OS has no help pages of its own.
    #[serde(default)]
    pub support_url: Option<String>,
    /// The support end of this release line (`YYYY-MM-DD`; os-release
    /// `SUPPORT_END`), the date by which the move to the next upstream base
    /// is promised (docs/support-policy.md). Left out when the variant has
    /// not declared one; `recupdate check` then reports no support state.
    /// Checked when the contract loads: a real calendar date, zero-padded.
    #[serde(default)]
    pub support_end: Option<String>,
    /// `os_id`; derived when the contract loads (not in the file).
    #[serde(skip)]
    pub default_hostname: String,
    /// `<default_hostname> login:`, the installed system's login prompt; derived
    /// when the contract loads (not in the file).
    #[serde(skip)]
    pub login_prompt: String,
}

/// The live UKIs, by role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveUkis {
    /// The default boot entry.
    pub live: String,
    /// Boots to the live init's emergency shell.
    pub emergency: String,
    /// Boots with the live init's debug output.
    pub debug: String,
}

/// The file names of a variant's build outputs, derived from `os_id` when the
/// contract loads (not in the file).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactNames {
    pub rootfs: String,
    pub overlay: String,
    pub initramfs_live: String,
    /// The installed system's own initramfs, which the ISO carries.
    pub initramfs_installed: String,
    pub live_uki: LiveUkis,
    /// The name an ISO is published under: `<os_id>-x86_64.iso`.
    pub release_iso: String,
    /// `<os_id>-x86_64`.
    iso_stem: String,
}

impl ArtifactNames {
    pub(crate) fn derive(os_id: &str) -> Self {
        let iso_stem = format!("{os_id}-x86_64");
        Self {
            rootfs: "filesystem.erofs".to_string(),
            overlay: "overlayfs.erofs".to_string(),
            initramfs_live: "initramfs-live.cpio.gz".to_string(),
            initramfs_installed: "initramfs-installed.img".to_string(),
            live_uki: LiveUkis {
                live: format!("{os_id}-live.efi"),
                emergency: format!("{os_id}-emergency.efi"),
                debug: format!("{os_id}-debug.efi"),
            },
            release_iso: format!("{iso_stem}.iso"),
            iso_stem,
        }
    }

    /// An ISO product's file: the release product is
    /// `<os_id>-x86_64.iso`, a test product `<os_id>-x86_64-<product>.iso`.
    pub fn iso(&self, product: ProductId) -> String {
        if product == ProductId::Release {
            self.release_iso.clone()
        } else {
            format!("{}-{}.iso", self.iso_stem, product.name())
        }
    }
}

/// Which upstream distribution supplies a variant's base packages.
///
/// Multiple variants can share a package format (`rpm` serves both Fedora and
/// Rocky Linux), so each variant declares its upstream explicitly (or lets
/// `PackageBaseContract::upstream` default `rpm` -> `fedora` and `apk` -> `alpine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageUpstream {
    Fedora,
    Rocky,
    Alpine,
}

impl PackageUpstream {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fedora => "fedora",
            Self::Rocky => "rocky",
            Self::Alpine => "alpine",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Fedora => "Fedora",
            Self::Rocky => "Rocky Linux",
            Self::Alpine => "Alpine",
        }
    }
}

/// What the rootfs takes from its base distribution, the same shape for
/// every package backend (`profile.packages`). `cargo xtask base lock
/// <distro>` resolves the packages and their dependencies from the release
/// into the backend's lock, which the rootfs recipes import.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageBaseContract {
    /// Which upstream distribution the packages come from (`fedora`, `rocky`,
    /// or `alpine`). When omitted, inferred from `profile.packages` (`rpm` ->
    /// `fedora`, `apk` -> `alpine`).
    #[serde(default)]
    pub upstream: Option<PackageUpstream>,
    /// The release: Fedora's number (`45`), Rocky Linux's minor release
    /// (`10.2`), or Alpine's branch (`v3.24`).
    pub release: String,
    /// The key the release signs its packages with, relative to the variant
    /// directory.
    pub signing_key: String,
    /// What the system wants. Both locks add the dependencies (requires and
    /// provides), so only the top-level packages are named.
    pub packages: Vec<String>,
    /// Capabilities the image supplies itself, so the rpm lock does not pull
    /// a package for them (Fedora's `system-release` would add fedora-release,
    /// which ships its own os-release).
    #[serde(default)]
    pub provided_elsewhere: Vec<String>,
}

impl PackageBaseContract {
    /// The upstream distribution supplying this variant's packages.
    pub fn upstream(&self, backend: distro_profile::PackageBackend) -> PackageUpstream {
        self.upstream.unwrap_or(match backend {
            distro_profile::PackageBackend::Rpm => PackageUpstream::Fedora,
            distro_profile::PackageBackend::Apk => PackageUpstream::Alpine,
        })
    }
}

/// Rootfs source policy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsSourceContract {
    pub recipe_script: String,
    /// Downloads the base's locked packages.
    pub preseed_recipe_script: String,
    pub base: PackageBaseContract,
}

/// Source ownership.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceContract {
    pub rootfs_source: RootfsSourceContract,
}

/// One category of the default software set: the recipes whose package-cache
/// files make one downloadable part of the release (`parts-<name>.tar.zst`,
/// docs/release-engineering.md, section 11).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopCategory {
    /// A lowercase word (letters, digits and '-'); the part is `parts-<name>`.
    pub name: String,
    /// Recipes of `[desktop].recipes`.
    pub recipes: Vec<String>,
}

/// The variant's default software set and what its group recipes are locked
/// and built from. The system image is the base alone; the default set is
/// installed through Recipe during the installation (recsetup's software
/// step): the release medium carries these recipes, and the packages they pin
/// come as downloadable parts, one per category.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopContract {
    /// The default set: group recipes of the public catalogue (`recipes/`,
    /// by name), installed into every target in this order by
    /// `recipe --system --root <target> install`; their `deps` come with them.
    pub recipes: Vec<String>,
    /// The default set cut into categories, in the order the parts are made:
    /// every recipe of `recipes` is in exactly one category. A package-cache
    /// file goes into the part of the first category whose recipes (with
    /// their deps) need it.
    pub categories: Vec<DesktopCategory>,
    /// Downloads the desktop lock: every package the group recipes' seeds
    /// need beyond the base lock (`cargo xtask base lock` resolves them; `base
    /// groups` shares them out into the recipes' pins). The release medium's
    /// package cache is filled from what it downloads.
    pub preseed_recipe_script: String,
    /// What compiling the desktop apps (`tools/gui/`) needs from the base
    /// release beside the base packages: the compiler, CMake and Qt's
    /// development files. `cargo xtask base lock` locks their dependencies
    /// minus the base lock's packages in the apps-build lock, in the same run
    /// as the desktop lock, so both name the same Qt. None of these packages
    /// is in an image; the compiled apps are published as a prebuilt tree that
    /// the `rec-apps` recipe pins.
    #[serde(default)]
    pub apps_build_packages: Vec<String>,
    /// Packages of the base distribution that no lock takes (RPM backend):
    /// `cargo xtask base lock` and `base groups` resolve as if the repository
    /// did not have them, and take a requirement on one of their names as met
    /// by the image. For another distribution's art and look (LevitateOS:
    /// Fedora's logos, backgrounds and Global Themes), which the variant
    /// replaces with its own files.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Downloads the apps-build lock's packages (desktop variants only).
    #[serde(default)]
    pub apps_build_preseed_recipe_script: Option<String>,
    /// Makes the root the desktop apps are compiled in: the base lock's and
    /// the apps-build lock's packages as one root image (desktop variants only).
    #[serde(default)]
    pub apps_build_root_recipe_script: Option<String>,
    /// A display server compiled from source instead of taken from a
    /// package: the OS recipe that compiles it in the apps-build root, whose
    /// tree the builder publishes as the prebuilt family `display-server`.
    /// AcornOS names XLibre here (Alpine has no package for it).
    #[serde(default)]
    pub display_server_recipe_script: Option<String>,
}

/// One mode's colours, each `#RRGGBB`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Palette {
    pub surface: String,
    pub surface_raised: String,
    pub surface_sunken: String,
    pub text: String,
    pub text_secondary: String,
    pub text_muted: String,
    pub rule: String,
    pub hairline: String,
    pub accent: String,
    pub highlight: String,
    pub band: String,
    pub on_band: String,
    pub ok: String,
    pub warn: String,
    pub bad: String,
}

/// A variant's colours in both modes; the mode it starts in is
/// `profile.appearance`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LookContract {
    pub light: Palette,
    pub dark: Palette,
}

/// A variant's whole contract: the shape of its `distro.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceContract {
    pub schema_version: u32,
    pub identity: DistroIdentity,
    /// The base facts the variant differs in.
    pub profile: Profile,
    /// The colours in each mode.
    pub look: LookContract,
    pub sources: SourceContract,
    pub desktop: DesktopContract,
    /// Prefer experimental Blood prebuilts (`Family::Blood`) for tools that have an
    /// unpromoted Blood port (Blood OS). Promoted tools (`Backend::Blood`) always come
    /// from `Family::Tools` (`rec*`), never `Family::Blood`.
    #[serde(default)]
    pub blood_tools: bool,
    /// Optional variant id whose kernel (pin, kconfig, and built bundle) this
    /// variant reuses unchanged. Avoids a second pin, kconfig, or kernel build.
    #[serde(default)]
    pub kernel_from: Option<String>,
    /// Derived from `identity` when the contract loads.
    #[serde(skip)]
    pub artifacts: ArtifactNames,
}

/// What every system provides, live and installed, on every variant:
/// `capabilities.txt`, which the rootfs producers also read.
const CAPABILITIES: &str = include_str!("../capabilities.txt");

/// `capabilities.txt` itself: the rootfs recipes' `capabilities` input.
pub fn capabilities_text() -> &'static str {
    CAPABILITIES
}

fn capabilities(kind: &'static str) -> impl Iterator<Item = &'static str> {
    CAPABILITIES.lines().filter_map(move |line| {
        let (entry, name) = line.trim().split_once(' ')?;
        (entry == kind).then(|| name.trim())
    })
}

/// The commands every system's rootfs has (`command` in `capabilities.txt`).
pub fn system_commands() -> impl Iterator<Item = &'static str> {
    capabilities("command")
}

/// The commands a desktop install and the live medium have, which the base
/// tree does not (`desktop-command` in `capabilities.txt`): the default set's
/// groups bring them.
pub fn desktop_commands() -> impl Iterator<Item = &'static str> {
    capabilities("desktop-command")
}

/// The UTF-8 locales every system has (`locale` in `capabilities.txt`), as
/// `<language>_<TERRITORY>`.
pub fn locales() -> impl Iterator<Item = &'static str> {
    capabilities("locale")
}

/// The install tools the live ISO adds to the installed system's commands.
pub const INSTALL_TOOLS: &[&str] = &["recpart", "recstrap", "recfstab", "recchroot", "recsetup"];

/// The program every system's base carries beside Recipe and recupdate, on
/// both install modes: recab (`usr/bin/recab`). It works only on an A/B
/// system; on a mutable one every A/B command refuses. An update replaces it
/// with the release's version, like every base file.
pub const BASE_TOOLS: &[&str] = &["recab"];

/// The recab app's and the Updater app's files that every system's base
/// carries, on both install modes, as the compiled desktop apps' tree holds
/// them: each app's program and polkit policy. The builder puts them into the
/// system tree (`base_apps`), so `base.tar.zst` has them and every update
/// replaces them. Without its launcher an app is offered to no one: only the
/// matching kind of installation gets the launcher and icon, from the rest of
/// [`AB_DESKTOP_APP_FILES`] and [`MUTABLE_DESKTOP_APP_FILES`].
pub const BASE_DESKTOP_APP_FILES: &[&str] = &[
    "usr/bin/recab-gui",
    "usr/share/polkit-1/actions/org.levitateos.recab.policy",
    "usr/bin/updater-gui",
    "usr/share/polkit-1/actions/org.levitateos.updater.policy",
];

/// Every file of the recab desktop app, as the compiled desktop apps' tree
/// holds them. The program and the policy are in every base
/// ([`BASE_DESKTOP_APP_FILES`]); the launcher and the icon
/// ([`mode_only_app_files`]) are what the release medium carries in recsetup's
/// A/B-only tree (`install_tools::AB_ONLY_TREE`, at these paths below it) and
/// the A/B boot step copies into the target: a mutable install shows no recab
/// app.
pub const AB_DESKTOP_APP_FILES: &[&str] = &[
    "usr/bin/recab-gui",
    "usr/share/applications/org.levitateos.recab.desktop",
    "usr/share/icons/hicolor/scalable/apps/org.levitateos.recab.svg",
    "usr/share/polkit-1/actions/org.levitateos.recab.policy",
];

/// Every file of the Updater desktop app (`tools/gui/updater`), as the
/// compiled desktop apps' tree holds them: the mirror image of
/// [`AB_DESKTOP_APP_FILES`]. The program and the policy are in every base;
/// the launcher and the icon are what the release medium carries in recsetup's
/// mutable-only tree (`install_tools::MUTABLE_ONLY_TREE`) and the mutable boot
/// step copies into the target: an A/B install shows no Updater (it updates
/// through recab).
pub const MUTABLE_DESKTOP_APP_FILES: &[&str] = &[
    "usr/bin/updater-gui",
    "usr/share/applications/org.levitateos.updater.desktop",
    "usr/share/icons/hicolor/scalable/apps/org.levitateos.updater.svg",
    "usr/share/polkit-1/actions/org.levitateos.updater.policy",
];

/// The files of `app` ([`AB_DESKTOP_APP_FILES`] or
/// [`MUTABLE_DESKTOP_APP_FILES`]) that are not in every base: its launcher and
/// icon, which only the matching kind of installation has.
pub fn mode_only_app_files(app: &[&'static str]) -> Vec<&'static str> {
    app.iter().copied().filter(|file| !BASE_DESKTOP_APP_FILES.contains(file)).collect()
}

impl ConformanceContract {
    /// The commands every installed system has, A/B or mutable: its privilege
    /// tool, every system's commands, the base's own tools ([`BASE_TOOLS`]:
    /// recab, which only an A/B system uses), and with the desktop flavour the
    /// default set's (`desktop-command`).
    pub fn installed_tools(&self, flavour: Flavour) -> Vec<String> {
        let desktop = (flavour == Flavour::Desktop).then(desktop_commands).into_iter().flatten();
        std::iter::once(self.profile.privilege.as_str())
            .chain(system_commands())
            .chain(BASE_TOOLS.iter().copied())
            .chain(desktop)
            .map(|tool| tool.to_string())
            .collect()
    }

    /// The commands the test-install-base ISO has: the install tools, then the
    /// installed system's. The live medium carries the `network` group, so it
    /// has the desktop commands whatever the flavour installed later.
    pub fn live_tools(&self) -> Vec<String> {
        let installed = self.installed_tools(Flavour::Desktop);
        INSTALL_TOOLS
            .iter()
            .map(|tool| tool.to_string())
            .filter(|tool| !installed.contains(tool))
            .chain(installed.iter().cloned())
            .collect()
    }
}
