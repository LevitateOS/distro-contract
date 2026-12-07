//! The products a variant builds and the scenarios that test them, each named
//! once. The builder, xtask and install-tests read these; none spells a
//! product or scenario name of its own.

use distro_profile::Flavour;

/// A product: the base system tree plus an overlay, which the builder
/// prepares and, for a release product, combines into a bootable ISO.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProductId {
    TestBaseRootfs,
    TestLiveSsh,
    TestInstallBase,
    Release,
    TestInstalledBoot,
}

impl ProductId {
    /// Every product. Each is the base system plus an overlay; the builder
    /// makes both as cached parts, so no product is built on another.
    pub const ALL: [ProductId; 5] = [
        ProductId::TestBaseRootfs,
        ProductId::TestLiveSsh,
        ProductId::TestInstallBase,
        ProductId::Release,
        ProductId::TestInstalledBoot,
    ];

    /// The name the CLIs take, and the product's release directory.
    pub fn name(self) -> &'static str {
        match self {
            Self::TestBaseRootfs => "test-base-rootfs",
            Self::TestLiveSsh => "test-live-ssh",
            Self::TestInstallBase => "test-install-base",
            Self::Release => "release",
            Self::TestInstalledBoot => "test-installed-boot",
        }
    }

    /// How the product is called in boot banners and boot menus.
    pub fn title(self) -> &'static str {
        match self {
            Self::TestBaseRootfs => "Test Base Rootfs",
            Self::TestLiveSsh => "Test Live SSH",
            Self::TestInstallBase => "Test Install Base",
            Self::Release => "Release",
            Self::TestInstalledBoot => "Test Installed Boot",
        }
    }

    /// What an ISO of the product installs: the base system alone, or (the
    /// release medium, which carries the default set) the base system with
    /// the variant's default software set (`[desktop].recipes`), installed
    /// through Recipe by recsetup's software step. Every product's rootfs is
    /// the same base system.
    pub fn flavour(self) -> Flavour {
        match self {
            Self::Release => Flavour::Desktop,
            _ => Flavour::Base,
        }
    }

    /// Whether the product is built into an ISO; test-installed-boot is
    /// only prepared.
    pub fn is_iso(self) -> bool {
        self != Self::TestInstalledBoot
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|product| product.name() == name)
    }

    /// The products built into an ISO.
    pub fn iso_products() -> impl Iterator<Item = ProductId> {
        Self::ALL.into_iter().filter(|product| product.is_iso())
    }

    /// The scenarios whose input includes this product's ISO, in run order.
    pub fn scenarios(self) -> impl Iterator<Item = ScenarioId> {
        ScenarioId::ALL
            .into_iter()
            .filter(move |scenario| scenario.input().iso == Some(self))
    }

    /// The scenario to run after building this product: the first that
    /// takes its ISO.
    pub fn next_scenario(self) -> Option<ScenarioId> {
        self.scenarios().next()
    }

    /// `test-base-rootfs | test-live-ssh | ...` over `products`.
    pub fn list(products: impl IntoIterator<Item = ProductId>) -> String {
        products
            .into_iter()
            .map(ProductId::name)
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

impl std::fmt::Display for ProductId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What a scenario consumes. Scenarios run independently: each needs only
/// its inputs to exist, never another scenario's pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioInput {
    /// The release product whose latest ISO the scenario uses.
    pub iso: Option<ProductId>,
    /// Whether it boots the disk of the latest successful install run.
    pub install_run: bool,
}

/// A named check of built products, run by install-tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScenarioId {
    BuildPreflight,
    TestLiveSsh,
    TestInstallBase,
    Install,
    InstallGuards,
    TestInstalledBoot,
    AutomatedLogin,
    Runtime,
    OtherRoot,
    DesktopBoot,
    Login,
    GroupMirrorFallback,
    Release10CacheWorkaround,
    LateUpdateFrom10,
    Update,
    MachineState,
    MachineStateUpdate,
    MachineState10,
    SettingsFallback,
    OtherRootGuard,
    MachineStateMutable,
}

impl ScenarioId {
    /// Every scenario, in run order. Every variant has every scenario;
    /// `test all` runs those [`in_test_all`](Self::in_test_all).
    pub const ALL: [ScenarioId; 21] = [
        ScenarioId::BuildPreflight,
        ScenarioId::TestLiveSsh,
        ScenarioId::TestInstallBase,
        ScenarioId::Install,
        ScenarioId::InstallGuards,
        ScenarioId::TestInstalledBoot,
        ScenarioId::AutomatedLogin,
        ScenarioId::Runtime,
        ScenarioId::OtherRoot,
        ScenarioId::DesktopBoot,
        ScenarioId::Login,
        ScenarioId::GroupMirrorFallback,
        ScenarioId::Release10CacheWorkaround,
        ScenarioId::LateUpdateFrom10,
        ScenarioId::Update,
        ScenarioId::MachineState,
        ScenarioId::MachineStateUpdate,
        ScenarioId::MachineState10,
        ScenarioId::SettingsFallback,
        ScenarioId::OtherRootGuard,
        ScenarioId::MachineStateMutable,
    ];

    /// The name the CLIs take, and the scenario's state and output key.
    pub fn key(self) -> &'static str {
        match self {
            Self::BuildPreflight => "build-preflight",
            Self::TestLiveSsh => "test-live-ssh",
            Self::TestInstallBase => "test-install-base",
            Self::Install => "install",
            Self::InstallGuards => "install-guards",
            Self::TestInstalledBoot => "test-installed-boot",
            Self::AutomatedLogin => "automated-login",
            Self::Runtime => "runtime",
            Self::OtherRoot => "other-root",
            Self::DesktopBoot => "desktop-boot",
            Self::Login => "login",
            Self::GroupMirrorFallback => "group-mirror-fallback",
            Self::Release10CacheWorkaround => "release-1.0-cache-workaround",
            Self::LateUpdateFrom10 => "late-update-from-1.0",
            Self::Update => "update",
            Self::MachineState => "machine-state",
            Self::MachineStateUpdate => "machine-state-update",
            Self::MachineState10 => "machine-state-1.0",
            Self::SettingsFallback => "settings-fallback",
            Self::OtherRootGuard => "other-root-guard",
            Self::MachineStateMutable => "machine-state-mutable",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::BuildPreflight => "Build Preflight",
            Self::TestLiveSsh => "Test Live SSH",
            Self::TestInstallBase => "Test Install Base",
            Self::Install => "Install",
            Self::InstallGuards => "Install Guards",
            Self::TestInstalledBoot => "Test Installed Boot",
            Self::AutomatedLogin => "Automated Login",
            Self::Runtime => "Runtime",
            Self::OtherRoot => "Other Root",
            Self::DesktopBoot => "Desktop Boot",
            Self::Login => "Login",
            Self::GroupMirrorFallback => "Group Mirror Fallback",
            Self::Release10CacheWorkaround => "Release 1.0 Cache Workaround",
            Self::LateUpdateFrom10 => "Late Update From 1.0",
            Self::Update => "Update",
            Self::MachineState => "Machine State",
            Self::MachineStateUpdate => "Machine State Update",
            Self::MachineState10 => "Machine State 1.0",
            Self::SettingsFallback => "Settings Fallback",
            Self::OtherRootGuard => "Other Root Guard",
            Self::MachineStateMutable => "Machine State Mutable",
        }
    }

    /// What the scenario checks, in a line.
    pub fn summary(self) -> &'static str {
        match self {
            Self::BuildPreflight => {
                "the test-base-rootfs ISO and the kernel match the contract, before any VM"
            }
            Self::TestLiveSsh => "the test-live-ssh ISO boots and takes an SSH login",
            Self::TestInstallBase => "the test-install-base ISO has its tools and its install screen",
            Self::Install => {
                "the selected base/desktop installer ISO installs the chosen layout; an A/B install has root B a copy of root A, A the boot default and the recab-started service enabled, a mutable install runs no recab (it has the program, no recab-started service and no installation record)"
            }
            Self::InstallGuards => {
                "with a second disk holding a Windows-type and an ext4 partition, a boot request naming either as root B is refused and both stay byte-identical; list-disks hides loops; a boot request over a killed configuration is refused; the re-run with another hostname replaces it, and the install boots with that hostname"
            }
            Self::TestInstalledBoot => "the installed disk boots",
            Self::AutomatedLogin => "root logs in on the installed system",
            Self::Runtime => {
                "the installed tools execute a native Recipe/Ginux worker without activating system packages"
            }
            Self::OtherRoot => {
                "on an A/B install, a change written into the unlocked other root boots with boot-other and becomes the default after it started; copy makes the roots equal; an other root that does not finish starting falls back to the previous root"
            }
            Self::DesktopBoot => {
                "the release ISO boots to the installer with the default software set it installs through Recipe"
            }
            Self::Login => {
                "on a desktop install with reclogin, the login screen runs on console 7 (reclogind, the greeter as reclogin), no SDDM is left, and console 1 keeps its text login"
            }
            Self::GroupMirrorFallback => {
                "on an installed system, printing installs from a recipe folder whose every pin URL answers 404: each package comes from the LevitateOS mirror"
            }
            Self::Release10CacheWorkaround => {
                "on an install of the published 1.0, printing fails to reinstall on a dead pin; the documented fetch-parts workaround installs it and leaves nothing behind"
            }
            Self::LateUpdateFrom10 => {
                "on an A/B install of the published 1.0, an update with a dead pin stops at step 3 and changes nothing; with the release's parts as a cache it boots the new Recipe"
            }
            Self::Update => {
                "published releases, installed, update to this build through a signed channel and boot it"
            }
            Self::MachineState => {
                "on an A/B install, settings changed in /etc (user and password, time zone, host name, NetworkManager, CUPS, login screen) survive restarts, recab copy and both roots, stay out of the roots' own /etc, and the overlay runs with its pinned options"
            }
            Self::MachineStateUpdate => {
                "on an A/B install, an update that adds a system account and changes shipped /etc files keeps the settings, adds the account to both places, shows the user's edited file as hidden; restore and reset bring back the earlier settings and the shipped file"
            }
            Self::MachineState10 => {
                "on an A/B install of the published 1.0, /etc writes fail read-only; after an update with the 1.0 tools the new root has the new recab and shared settings, machine-state passes, and the next copy drops the retired policy"
            }
            Self::SettingsFallback => {
                "on an A/B install, the shipped-settings entry gets past a broken login file with today's passwords, falls back on an empty shadow; a damaged upper boots locked; root-owned paths are removed or set aside from the upper"
            }
            Self::OtherRootGuard => {
                "on an A/B install, recab copy and update refuse a hand-changed other root (exit 21) until --discard-changes, update with nothing newer changes nothing, a stuck root is recreated only after the guard, and a killed copy or update leaves no entry"
            }
            Self::MachineStateMutable => {
                "on a mutable install, the machine-state setting changes work and survive a restart, and recab status says the system is not A/B"
            }
        }
    }

    /// Installed checks select the exact requested system flavour; live-only
    /// scenarios retain the product whose capability they explicitly exercise.
    pub fn input_for(self, flavour: Flavour) -> ScenarioInput {
        if flavour == Flavour::Desktop
            && matches!(self, Self::Install | Self::InstallGuards | Self::BuildPreflight)
        {
            ScenarioInput {
                iso: Some(ProductId::Release),
                install_run: false,
            }
        } else {
            self.input()
        }
    }
    pub fn input(self) -> ScenarioInput {
        let iso = |product| ScenarioInput {
            iso: Some(product),
            install_run: false,
        };
        match self {
            Self::BuildPreflight => iso(ProductId::TestBaseRootfs),
            Self::TestLiveSsh => iso(ProductId::TestLiveSsh),
            Self::TestInstallBase | Self::Install | Self::InstallGuards => {
                iso(ProductId::TestInstallBase)
            }
            Self::DesktopBoot => iso(ProductId::Release),
            Self::TestInstalledBoot
            | Self::AutomatedLogin
            | Self::Runtime
            | Self::OtherRoot
            | Self::Login
            | Self::GroupMirrorFallback
            | Self::Release10CacheWorkaround
            | Self::MachineState
            | Self::SettingsFallback
            | Self::MachineStateMutable => {
                ScenarioInput {
                    iso: None,
                    install_run: true,
                }
            }
            // The release the 1.0 install updates to: the newest local release build.
            Self::LateUpdateFrom10 => ScenarioInput {
                iso: Some(ProductId::Release),
                install_run: true,
            },
            // The release the published releases update to: the newest local release
            // build. The published releases are downloaded and installed by the scenario.
            Self::Update => iso(ProductId::Release),
            // The release the machine-state updates apply, or the guard serves:
            // the newest local release build.
            Self::MachineStateUpdate | Self::MachineState10 | Self::OtherRootGuard => {
                ScenarioInput {
                    iso: Some(ProductId::Release),
                    install_run: true,
                }
            }
        }
    }

    /// Whether `cargo xtask run` can boot the scenario's input for you: a
    /// scenario that only boots its input, an ISO or the installed disk.
    pub fn is_runnable(self) -> bool {
        matches!(
            self,
            Self::TestLiveSsh | Self::TestInstallBase | Self::TestInstalledBoot | Self::DesktopBoot
        )
    }

    /// Whether `test all` runs the scenario. desktop-boot does not: its
    /// input, the release ISO, is a build of its own (its overlay carries the
    /// default set's recipes and every package they pin) that the base loop
    /// never makes, so `test all` would always report it missing. It runs by
    /// name: `cargo xtask test desktop-boot <distro>`. login does not either:
    /// it needs a desktop install (`--flavour desktop`), which the base loop
    /// never makes, so it would only ever be skipped there. It runs by name:
    /// `cargo xtask test login <distro> --flavour desktop`.
    /// group-mirror-fallback reaches upstream and the LevitateOS mirror over
    /// the internet, which no other scenario of the loop does; it runs by
    /// name. release-1.0-cache-workaround and late-update-from-1.0 need an
    /// install of the published 1.0 (`--install-run`); they run by name.
    /// update downloads published releases from GitHub and needs a release
    /// build with a higher serial; it runs by name, once per `--mode`.
    /// machine-state-update and other-root-guard need a release build (the
    /// guard also reaches GitHub through Recipe), and machine-state-1.0 an
    /// install of the published 1.0; they run by name.
    pub fn in_test_all(self) -> bool {
        !matches!(
            self,
            Self::DesktopBoot
                | Self::Login
                | Self::GroupMirrorFallback
                | Self::Release10CacheWorkaround
                | Self::LateUpdateFrom10
                | Self::Update
                | Self::MachineStateUpdate
                | Self::MachineState10
                | Self::OtherRootGuard
        )
    }
}

impl std::fmt::Display for ScenarioId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}
