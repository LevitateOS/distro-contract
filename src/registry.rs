//! The products a variant builds and the scenarios that test them, each named
//! once. The builder, xtask and install-tests read these; none spells a
//! product or scenario name of its own.

use distro_profile::Flavour;

/// A product: the base system tree plus an overlay, which the builder
/// prepares and, for a release product, combines into a bootable ISO.
/// `Container` is the AcornOS base as an OCI image: prepared, never an ISO,
/// with no A/B and no recab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProductId {
    TestBaseRootfs,
    TestLiveSsh,
    TestInstallBase,
    Release,
    /// The release built from the release's own parts, with the test
    /// initramfs (serial test shell, sshd, boot injection): what the desktop
    /// scenarios boot, since release media carry no test hooks.
    TestRelease,
    TestInstalledBoot,
    Container,
}

impl ProductId {
    /// Every product. Each is the base system plus an overlay; the builder
    /// makes both as cached parts, so no product is built on another
    /// (test-release links the release's, [`parts_product`](Self::parts_product)).
    pub const ALL: [ProductId; 7] = [
        ProductId::TestBaseRootfs,
        ProductId::TestLiveSsh,
        ProductId::TestInstallBase,
        ProductId::Release,
        ProductId::TestRelease,
        ProductId::TestInstalledBoot,
        ProductId::Container,
    ];

    /// The name the CLIs take, and the product's release directory.
    pub fn name(self) -> &'static str {
        match self {
            Self::TestBaseRootfs => "test-base-rootfs",
            Self::TestLiveSsh => "test-live-ssh",
            Self::TestInstallBase => "test-install-base",
            Self::Release => "release",
            Self::TestRelease => "test-release",
            Self::TestInstalledBoot => "test-installed-boot",
            Self::Container => "container",
        }
    }

    /// How the product is called in boot banners and boot menus.
    pub fn title(self) -> &'static str {
        match self {
            Self::TestBaseRootfs => "Test Base Rootfs",
            Self::TestLiveSsh => "Test Live SSH",
            Self::TestInstallBase => "Test Install Base",
            Self::Release => "Release",
            Self::TestRelease => "Test Release",
            Self::TestInstalledBoot => "Test Installed Boot",
            Self::Container => "Container",
        }
    }

    /// What an ISO of the product installs: the base system alone, or (the
    /// release medium, which carries the default set) the base system with
    /// the variant's default software set (`[desktop].recipes`), installed
    /// through Recipe by recsetup's software step. Every product's rootfs is
    /// the same base system.
    pub fn flavour(self) -> Flavour {
        match self {
            Self::Release | Self::TestRelease => Flavour::Desktop,
            _ => Flavour::Base,
        }
    }

    /// The product whose system and overlay parts this one is built from:
    /// `release` for test-release (the same rootfs and overlay, so no package
    /// is built or fetched twice), and the product itself otherwise.
    pub fn parts_product(self) -> Self {
        match self {
            Self::TestRelease => Self::Release,
            product => product,
        }
    }

    /// Whether the product is built into an ISO; test-installed-boot and
    /// container are only prepared.
    pub fn is_iso(self) -> bool {
        !matches!(self, Self::TestInstalledBoot | Self::Container)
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
    /// Whether it boots the disk of the latest successful install run
    /// (`--install-run` names another one). `false` for a scenario that makes
    /// its own install, see [`ScenarioId::installs_published_1_0`].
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
    Encrypted,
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
    MutableUpdate,
    AppUpdate,
    InterruptedChange,
    ReleaseMedia,
    BusyboxReproducible,
    AbBadBootFiles,
    AbHeldBack,
    AbUnhealthyOther,
    AbLock,
    AbOlderRoot,
    AbCombine,
    FirmwareEntryPrepopulated,
    SharedEspForeignFallback,
    LoaderRefresh,
    LoaderRefreshSameVersion,
    LoaderRefreshUserEntry,
    EspChecks,
    BootOtherNoEfivars,
    EspPrivate,
    Session,
    GuestSession,
    SuspendLock,
    ChannelTrust,
    ChannelCompat10,
    UpdateBridge,
    RecmcpMorning,
    RecmcpOneRoot,
    RecmcpLimits,
    RecmcpEvents,
    RecmcpAgent,
    Firewall,
    FirewallUpdate,
    FirewallContainers,
    FirewallAgent,
    AgentMark,
    AgentLook,
    ColdFetch,
    Container,
}

impl ScenarioId {
    /// Every scenario, in run order. Every variant has every scenario;
    /// `test all` runs those [`in_test_all`](Self::in_test_all).
    pub const ALL: [ScenarioId; 60] = [
        ScenarioId::BuildPreflight,
        ScenarioId::TestLiveSsh,
        ScenarioId::TestInstallBase,
        ScenarioId::Install,
        ScenarioId::InstallGuards,
        ScenarioId::Encrypted,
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
        ScenarioId::MutableUpdate,
        ScenarioId::AppUpdate,
        ScenarioId::InterruptedChange,
        ScenarioId::ReleaseMedia,
        ScenarioId::BusyboxReproducible,
        ScenarioId::AbBadBootFiles,
        ScenarioId::AbHeldBack,
        ScenarioId::AbUnhealthyOther,
        ScenarioId::AbLock,
        ScenarioId::AbOlderRoot,
        ScenarioId::AbCombine,
        ScenarioId::FirmwareEntryPrepopulated,
        ScenarioId::SharedEspForeignFallback,
        ScenarioId::LoaderRefresh,
        ScenarioId::LoaderRefreshSameVersion,
        ScenarioId::LoaderRefreshUserEntry,
        ScenarioId::EspChecks,
        ScenarioId::BootOtherNoEfivars,
        ScenarioId::EspPrivate,
        ScenarioId::Session,
        ScenarioId::GuestSession,
        ScenarioId::SuspendLock,
        ScenarioId::ChannelTrust,
        ScenarioId::ChannelCompat10,
        ScenarioId::UpdateBridge,
        ScenarioId::RecmcpMorning,
        ScenarioId::RecmcpOneRoot,
        ScenarioId::RecmcpLimits,
        ScenarioId::RecmcpEvents,
        ScenarioId::RecmcpAgent,
        ScenarioId::Firewall,
        ScenarioId::FirewallUpdate,
        ScenarioId::FirewallContainers,
        ScenarioId::FirewallAgent,
        ScenarioId::AgentMark,
        ScenarioId::AgentLook,
        ScenarioId::ColdFetch,
        ScenarioId::Container,
    ];

    /// The name the CLIs take, and the scenario's state and output key.
    pub fn key(self) -> &'static str {
        match self {
            Self::BuildPreflight => "build-preflight",
            Self::TestLiveSsh => "test-live-ssh",
            Self::TestInstallBase => "test-install-base",
            Self::Install => "install",
            Self::InstallGuards => "install-guards",
            Self::Encrypted => "encrypted",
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
            Self::MutableUpdate => "mutable-update",
            Self::AppUpdate => "app-update",
            Self::InterruptedChange => "interrupted-change",
            Self::ReleaseMedia => "release-media",
            Self::BusyboxReproducible => "busybox-reproducible",
            Self::AbBadBootFiles => "ab-bad-boot-files",
            Self::AbHeldBack => "ab-held-back",
            Self::AbUnhealthyOther => "ab-unhealthy-other",
            Self::AbLock => "ab-lock",
            Self::AbOlderRoot => "ab-older-root",
            Self::AbCombine => "ab-combine",
            Self::FirmwareEntryPrepopulated => "firmware-entry-prepopulated",
            Self::SharedEspForeignFallback => "shared-esp-foreign-fallback",
            Self::LoaderRefresh => "loader-refresh",
            Self::LoaderRefreshSameVersion => "loader-refresh-same-version",
            Self::LoaderRefreshUserEntry => "loader-refresh-user-entry",
            Self::EspChecks => "esp-checks",
            Self::BootOtherNoEfivars => "boot-other-no-efivars",
            Self::EspPrivate => "esp-private",
            Self::Session => "session",
            Self::GuestSession => "guest-session",
            Self::SuspendLock => "suspend-lock",
            Self::ChannelTrust => "channel-trust",
            Self::ChannelCompat10 => "channel-compat-1.0",
            Self::UpdateBridge => "update-bridge",
            Self::RecmcpMorning => "recmcp-morning",
            Self::RecmcpOneRoot => "recmcp-one-root",
            Self::RecmcpLimits => "recmcp-limits",
            Self::RecmcpEvents => "recmcp-events",
            Self::RecmcpAgent => "recmcp-agent",
            Self::Firewall => "firewall",
            Self::FirewallUpdate => "firewall-update",
            Self::FirewallContainers => "firewall-containers",
            Self::FirewallAgent => "firewall-agent",
            Self::AgentMark => "agent-mark",
            Self::AgentLook => "agent-look",
            Self::ColdFetch => "cold-fetch",
            Self::Container => "container",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::BuildPreflight => "Build Preflight",
            Self::TestLiveSsh => "Test Live SSH",
            Self::TestInstallBase => "Test Install Base",
            Self::Install => "Install",
            Self::InstallGuards => "Install Guards",
            Self::Encrypted => "Encrypted",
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
            Self::MutableUpdate => "Mutable Update",
            Self::AppUpdate => "App Update",
            Self::InterruptedChange => "Interrupted Change",
            Self::ReleaseMedia => "Release Media",
            Self::BusyboxReproducible => "Busybox Reproducible",
            Self::AbBadBootFiles => "A/B Bad Boot Files",
            Self::AbHeldBack => "A/B Held Back",
            Self::AbUnhealthyOther => "A/B Unhealthy Other",
            Self::AbLock => "A/B Lock",
            Self::AbOlderRoot => "A/B Older Root",
            Self::AbCombine => "A/B Combine",
            Self::FirmwareEntryPrepopulated => "Firmware Entry Prepopulated",
            Self::SharedEspForeignFallback => "Shared ESP Foreign Fallback",
            Self::LoaderRefresh => "Loader Refresh",
            Self::LoaderRefreshSameVersion => "Loader Refresh Same Version",
            Self::LoaderRefreshUserEntry => "Loader Refresh User Entry",
            Self::EspChecks => "ESP Checks",
            Self::BootOtherNoEfivars => "Boot Other Without EFI Variables",
            Self::EspPrivate => "ESP Private",
            Self::Session => "Session",
            Self::GuestSession => "Guest Session",
            Self::SuspendLock => "Suspend Lock",
            Self::ChannelTrust => "Channel Trust",
            Self::ChannelCompat10 => "Channel Compat 1.0",
            Self::UpdateBridge => "Update Bridge",
            Self::RecmcpMorning => "recmcp Morning",
            Self::RecmcpOneRoot => "recmcp One Root",
            Self::RecmcpLimits => "recmcp Limits",
            Self::RecmcpEvents => "recmcp Events",
            Self::RecmcpAgent => "recmcp Agent",
            Self::Firewall => "Firewall",
            Self::FirewallUpdate => "Firewall Update",
            Self::FirewallContainers => "Firewall Containers",
            Self::FirewallAgent => "Firewall Agent",
            Self::AgentMark => "Agent Mark",
            Self::AgentLook => "Agent Look",
            Self::ColdFetch => "Cold Fetch",
            Self::Container => "Container",
        }
    }

    /// What the scenario checks, in a line.
    pub fn summary(self) -> &'static str {
        match self {
            Self::BuildPreflight => {
                "the test-base-rootfs ISO and the kernel match the contract, before any VM"
            }
            Self::TestLiveSsh => "the test-live-ssh ISO boots and takes an SSH login",
            Self::TestInstallBase => "the test-install-base ISO has its tools and its install screen, and its live system runs its services (the test-live-ssh checks)",
            Self::Install => {
                "the selected base/desktop installer ISO installs the chosen layout; an A/B install has root B a copy of root A, A the boot default and the recab-started service enabled, a mutable install runs no recab (it has the program, no recab-started service and no installation record)"
            }
            Self::InstallGuards => {
                "with a second disk holding a Windows-type and an ext4 partition, a boot request naming either as root B is refused and both stay byte-identical; list-disks hides loops; a boot request over a killed configuration is refused; the re-run with another hostname replaces it, and the install boots with that hostname"
            }
            Self::Encrypted => {
                "a fresh install with disk encryption and the German keymap: the partitions are LUKS2 with the expected key slots, the boot prompt shows on the screen and the serial console, refuses a wrong passphrase and asks again, takes the right one, the recovery key, and on the keyboard a passphrase set with the US layout at the second try; on A/B /var and the other root open without a prompt, recab merge and boot-other work and the other root boots with one prompt; the raw ESP holds no key"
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
                "the test-release ISO (the release's parts with the test initramfs) boots to the installer with the default software set it installs through Recipe"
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
                "on an A/B install, settings changed in /etc (user and password, time zone, host name, NetworkManager, CUPS, login screen) survive restarts, recab merge and both roots, stay out of the roots' own /etc, and the overlay runs with its pinned options"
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
                "on an A/B install, recab merge and update keep the other root's own changes, made by hand or by Recipe, and only copy --fresh drops them; update with nothing newer changes nothing, a stuck root is recreated, and a killed copy or update leaves no entry"
            }
            Self::MachineStateMutable => {
                "on a mutable install, the machine-state setting changes work and survive a restart, and recab status says the system is not A/B"
            }
            Self::MutableUpdate => {
                "on a mutable install, recupdate apply updates to a made-up next release that adds a system account and changes shipped /etc files: the new boot entry is the default and starts, the settings and the user's edited file are kept with the release's version beside it, and applying again changes nothing"
            }
            Self::AppUpdate => {
                "on an A/B or a mutable install, a signed update of Firefox in a local list of program updates is found by recipe refresh system, installed by recipe --system update firefox and still there after the restart, with the release complete and Firefox starting; rec-apps and recboot update the same way; a list changed after signing, with a lower number or for another system changes nothing"
            }
            Self::InterruptedChange => {
                "on a mutable install, a recipe --system install whose power is cut early in staging, in committing and after the receipt is written is reported as interrupted after the restart; recover undoes or finishes it, the root equals the state before or after, the services are clean; recover from the install medium (--root /mnt) does the same"
            }
            Self::BusyboxReproducible => {
                "with no VM: busybox-static builds twice from this checkout to the same SHA-256, and once more to it from the release's mirrored busybox and musl tarballs and build tar alone"
            }
            Self::ReleaseMedia => {
                "the release ISO itself ignores a BOOT_INJECT medium: no SSH login with its key, no injected keys, no sshd, no serial test profile, no forced video mode; the live-help way (add a key, start sshd) gives an SSH login"
            }
            Self::AbBadBootFiles => {
                "on an A/B install, a trial of the other root whose initramfs is for another kernel release restarts by itself into the default; after a role swap only the other root's entries carry the trial option; with the default on a missing entry neither does and recab started stays for repair"
            }
            Self::AbHeldBack => {
                "on an A/B install, a trial of the other root with a service that failed nowhere before finishes but is held back (not the default); Recipe still installs into the other root, and the next start goes back to it; recab keep during startup makes the trial root the default and writes the baseline when startup ends"
            }
            Self::AbUnhealthyOther => {
                "on an A/B install, an other root with a broken filesystem or an unfinished Recipe write is unhealthy after recab started: boot-other refuses with the reason, --unchecked picks it, status reads the cached checks without e2fsck"
            }
            Self::Session => {
                "on a desktop install made through the install screen, the user `scenario` logs in at the login screen through the VM's keyboard: a session for the user starts with the desktop (Plasma, or LXQt on XLibre), PipeWire and WirePlumber; sudo or doas asks for the password and takes it; a wrong password starts no session; the same checks fail while the login screen still shows"
            }
            Self::SuspendLock => {
                "on a desktop install made through the install screen, the logged-in session of the user `scenario` locks across suspend and wake (Plasma's locker, or XScreenSaver on LXQt): a wrong password typed through the VM's keyboard leaves it locked, the right one unlocks it with the same session and the same desktop processes, and a lock asked for by the person unlocks the same way"
            }
            Self::GuestSession => {
                "on a desktop install, guest = on and autologin = guest start an active local guest session on a tmpfs home that polkit refuses system network settings, time and other system actions and allows network control and mounting; a polkit rule file read before the guest's turns the guest off at start and at the next guest login, as does a changed copy of the guest's rule in /etc, until guest_rules_check = off; ending the guest leaves nothing of uid 60600. On a 1.0 install (the old rule name) it checks the hole instead: system network settings and the time zone allowed for the guest"
            }
            Self::AbLock => {
                "on an A/B install, recab copy waits for a running recipe --system install, naming it, and copies after it ends; while a Recipe build runs a program in Ginux no guest descendant (CLI, guard or helper) inherits recab's lock, and after Recipe ends no process keeps it and recab copy takes it at once"
            }
            Self::AbOlderRoot => {
                "on an A/B install, Recipe installs into a root that is behind without a question, boot-other warns that it is older and --older starts it, recab merge keeps what the other root has of its own, and recab copy --fresh drops for good the changes of a root that could not start"
            }
            Self::AbCombine => {
                "on an A/B install whose roots both changed, recab merge stops at clashes, one a program updated in one root and changed by hand in the other, writes nothing until --take answers them, and the merged root holds every change after a restart; a merge killed during recipe replay leaves a root that boot-other refuses, and the next merge finishes it"
            }
            Self::FirmwareEntryPrepopulated => {
                "with a foreign Boot0000 first in the UEFI variables (a program that powers the VM off), the install boots; its firmware entry is first and the foreign one second and unchanged; the entry read from the VARS file is the load option for this ESP named after the OS"
            }
            Self::SharedEspForeignFallback => {
                "an install beside another system's EFI/BOOT/BOOTX64.EFI keeps it byte-identical and starts through its own entry; with efivarfs read-only recsetup is refused (nothing would start the system), and --take-fallback keeps it as BOOTX64.EFI.<ID>-saved and boots"
            }
            Self::LoaderRefresh => {
                "the published 1.0, updated to a build with a newer systemd-boot: nothing changes before the new root started; then the loader in EFI/<ID>/ with 1.0's as .previous, two firmware entries in order, EFI/systemd/ gone, the fallback the new loader; an older loader never comes back"
            }
            Self::LoaderRefreshSameVersion => {
                "the published 1.0, updated to a build carrying 1.0's own systemd-boot: the loader moves into EFI/<ID>/, every firmware entry names a file that exists, and the system boots through its entry with EFI/BOOT/BOOTX64.EFI deleted"
            }
            Self::LoaderRefreshUserEntry => {
                "on the published 1.0 with a hand-made Boot0005 for EFI/systemd/systemd-bootx64.efi put first, the update's refresh repoints it at EFI/<ID>/ in its place and no entry names a missing file"
            }
            Self::EspChecks => {
                "recsetup refuses a /boot that is not mounted, on ext4, or vfat of partition type Linux data with the stated text; --esp-type-any passes the last, and that mutable install updates, and recboot refresh only warns about the type"
            }
            Self::BootOtherNoEfivars => {
                "on an A/B install with efivarfs read-only, recab boot-other exits 20 with the boot-menu line, recab update finishes with next_boot choose-in-menu, the root picked in the menu by send-key boots and becomes the default through loader.conf"
            }
            Self::EspPrivate => {
                "a new install mounts the ESP with fmask=0077,dmask=0077; from the published 1.0, mutable gets its fstab rewritten once by recboot refresh, A/B gets the private mount with the second update"
            }
            Self::ChannelTrust => {
                "with no VM: the built recupdate accepts a fresh, an expired and a stale channel with the stated warning, refuses a channel signed only by a withdrawn key until --trust-revoked-key or its environment names that key, applies the root-only revocation list with its serial and root-key rules, reports channel errors (not offline) in available.json, and verifies fetch-parts --from offline with the floor and its date; the published 1.0 recupdate still accepts the withdrawn key and records no channel error. A resumed apply needs root and runs in the VM scenarios, not here"
            }
            Self::ChannelCompat10 => {
                "with no VM: the published <os>-1 recupdate accepts a channel written the new way (channel, keys, source) and a bridge.json address, refuses a two-line .sig, and the keys of that base verify the current public channel and its release"
            }
            Self::RecmcpMorning => {
                "on an A/B desktop install made through the install screen, claude-code, codex and opencode installed with Recipe, and Claude Code installed its maker's way, list the system's MCP server as connected with nothing else typed; over the recorded command line an ordinary account installs a program for itself, is refused for everyone without a grant, and with the named commands copies the root, installs there, starts it and restarts; the program is there and the old root is unchanged"
            }
            Self::RecmcpOneRoot => {
                "on a mutable install, the MCP server refuses `prepare` and gives no grant for it; with `change` a program for everyone goes into the running system and is removed again, and a restart is refused while Recipe writes the system; on AcornOS also a service is started and stopped"
            }
            Self::RecmcpLimits => {
                "on an A/B desktop install, the MCP server refuses what the grant does not cover and what it never does (protected services, programs the person can write, settings outside its list, a restart too early or during a write), and after each refusal the system is as before; what it allows takes effect, survives a firewall reload and a restart, and is in the journal; on AcornOS with doas and OpenRC, also the service list and every action, the helper under the caller's limits and with its caller killed, `logs`, and recmcp's own record"
            }
            Self::RecmcpEvents => {
                "on an A/B install, a service that fails arrives as the MCP event service_failed once, also after the connection was broken off; a root that did not start well arrives as root_fell_back, and the tool `system` tells the same after the fall back; on AcornOS one service fails to start and one is killed, a forged log line gives no event, and recab's fell-back.json is readable afterwards"
            }
            Self::RecmcpAgent => {
                "on an A/B desktop install, the real OpenCode with the key of the release test answers five questions three times each, in a new session each, and the first tool it calls is one of this system's MCP server; without the key file the scenario is not run"
            }
            Self::Firewall => {
                "recfirewall on an installed desktop: only what its file opens answers other machines over IPv4 and IPv6; changes through MCP survive a restart and hold before the network; check, who may, the lock, SSH over SSH, large files, bridges, a broken file, recab settings"
            }
            Self::FirewallUpdate => {
                "A published release with ports opened in firewalld updates to this build, on two roots or one: they are kept, nothing closed opens at any moment, and the older root still has its own"
            }
            Self::FirewallContainers => {
                "Published ports and guests of the real Podman and libvirt behind recfirewall; not runnable: no recipe installs either"
            }
            Self::FirewallAgent => {
                "OpenCode with a real model makes a listening service reachable for private addresses only, with the firewall tools alone (needs the model's key)"
            }
            Self::AgentMark => {
                "on an A/B install, a stand-in for the mark of docs/ai-accounts.md (a cgroup of root's and a check in sudo's PAM step) is probed: sudo inside and outside it, who can get in or reach in, what leaves it and what cgroup.kill ends; a report names each hole that is real"
            }
            Self::AgentLook => {
                "on an A/B install, a stand-in for an agent that may only look (docs/ai-accounts.md, section 14) tries to get out of its walls: to the person's service manager, the launcher, the real home, other processes, terminals and SSH; each must fail inside the walls and work without them"
            }
            Self::ColdFetch => {
                "the published release medium of the distro installs through recsetup's software step with empty caches, every package part taken from the real public servers with the shipped keys and no override; a missing part or a wrong hash fails with the part's URL and HTTP status; the installed system has the receipts of the medium's default groups and boots once. Not run yet"
            }
            Self::Container => {
                "the AcornOCI OCI image archive matches its recorded manifest digest and loads in Podman; its container runs the contract's /etc/os-release, has BusyBox, HTTPS, Recipe, recmcp and recagent, leaves the command its process number and exit status, repairs a full disk by itself with an agent program, and its recmcp server answers initialize and tools/list"
            }
            Self::UpdateBridge => {
                "a published 1.0 installed in either mode updates through the old-key-signed release asset, and a fresh 1.0 install does the same through bridge.json; the updated system follows a channel signed only by the new key; a fetched release is verified with the network off; the old recab beside the new recupdate refuses an unchecked revocation list and goes on with RECUPDATE_SKIP_REVOCATION_CHECK=1; a 1.1 ISO installs with the old key retired (its old-key-signed medium and old, new and root keys in the base), and again after its revocation online and with the parts from a local folder"
            }
        }
    }

    /// Installed checks select the exact requested system flavour; live-only
    /// scenarios retain the product whose capability they explicitly exercise.
    /// The desktop flavour boots test-release: the release's parts with the
    /// test initramfs the harness logs in through.
    pub fn input_for(self, flavour: Flavour) -> ScenarioInput {
        if flavour == Flavour::Desktop
            && matches!(
                self,
                Self::Install | Self::InstallGuards | Self::Encrypted | Self::BuildPreflight
            )
        {
            ScenarioInput {
                iso: Some(ProductId::TestRelease),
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
            Self::TestInstallBase | Self::Install | Self::InstallGuards | Self::Encrypted => {
                iso(ProductId::TestInstallBase)
            }
            Self::DesktopBoot => iso(ProductId::TestRelease),
            // The shipped medium itself, never a test build of it.
            Self::ReleaseMedia => iso(ProductId::Release),
            // The release run whose sources.json names the source files; no VM.
            Self::BusyboxReproducible => iso(ProductId::Release),
            Self::TestInstalledBoot
            | Self::AutomatedLogin
            | Self::Runtime
            | Self::OtherRoot
            | Self::Login
            | Self::GroupMirrorFallback
            | Self::Release10CacheWorkaround
            | Self::MachineState
            | Self::SettingsFallback
            | Self::MachineStateMutable
            | Self::AbBadBootFiles
            | Self::AbHeldBack
            | Self::AbUnhealthyOther
            | Self::AbLock
            | Self::AbOlderRoot
            | Self::AbCombine
            | Self::Session
            | Self::GuestSession
            | Self::SuspendLock
            | Self::RecmcpMorning
            | Self::RecmcpOneRoot
            | Self::RecmcpLimits
            | Self::RecmcpEvents
            | Self::RecmcpAgent
            | Self::Firewall
            | Self::FirewallAgent
            | Self::AgentMark
            | Self::AgentLook => {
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
            // build. The published releases are downloaded and installed by the scenario;
            // machine-state-1.0 takes an install of the published 1.0 with
            // --install-run instead (`installs_published_1_0`).
            Self::Update | Self::MachineState10 | Self::FirewallUpdate => iso(ProductId::Release),
            // The install medium the rescue boots with the installed disk.
            Self::InterruptedChange => ScenarioInput {
                iso: Some(ProductId::TestInstallBase),
                install_run: true,
            },
            // The release the machine-state update applies, or the guard serves
            // (app-update takes its manifest alone):
            // the newest local release build.
            Self::MachineStateUpdate
            | Self::MutableUpdate
            | Self::AppUpdate
            | Self::OtherRootGuard => ScenarioInput {
                iso: Some(ProductId::Release),
                install_run: true,
            },
            // Fresh installs from the install medium onto disks and UEFI
            // variables the scenario prepares; esp-checks also serves the
            // newest local release build to its install.
            Self::FirmwareEntryPrepopulated | Self::SharedEspForeignFallback | Self::EspChecks => {
                iso(ProductId::TestInstallBase)
            }
            // The published 1.0, installed by the scenario, updates to the
            // newest local release build.
            Self::LoaderRefresh | Self::LoaderRefreshSameVersion | Self::LoaderRefreshUserEntry => {
                iso(ProductId::Release)
            }
            // The install run, and the newest local release build it updates to.
            Self::BootOtherNoEfivars | Self::EspPrivate => ScenarioInput {
                iso: Some(ProductId::Release),
                install_run: true,
            },
            // The published 1.0 it installs and the newest local release build it updates
            // to; the scenario downloads and installs both itself.
            Self::UpdateBridge => iso(ProductId::Release),
            // Takes the published ISO of the distro itself, and no local build.
            Self::ColdFetch => ScenarioInput {
                iso: None,
                install_run: false,
            },
            // Host scenarios: no VM, no ISO and no install run. firewall-containers
            // never runs, and says why.
            Self::ChannelTrust | Self::ChannelCompat10 | Self::Container | Self::FirewallContainers => ScenarioInput {
                iso: None,
                install_run: false,
            },
        }
    }

    /// Whether the scenario runs the AcornOCI `container` product and needs
    /// that product in its gate level for the distros it runs on.
    pub fn needs_container_product(self) -> bool {
        matches!(self, Self::Container)
    }

    /// Whether `cargo xtask run` can boot the scenario's input for you: a
    /// scenario that only boots its input, an ISO or the installed disk.
    pub fn is_runnable(self) -> bool {
        matches!(
            self,
            Self::TestLiveSsh | Self::TestInstallBase | Self::TestInstalledBoot | Self::DesktopBoot
        )
    }

    /// Whether the scenario needs an install made through the install screen
    /// (`driver: ui`), the only kind that has the user `scenario`; every other
    /// installed-system scenario takes an install of either driver.
    pub fn needs_ui_driver(self) -> bool {
        matches!(
            self,
            Self::Session
                | Self::SuspendLock
                | Self::RecmcpMorning
                | Self::RecmcpLimits
                | Self::RecmcpAgent
                | Self::FirewallAgent
        )
    }

    /// Whether the scenario boots an install of the published 1.0 that it
    /// makes itself (downloaded, checked against the production keys,
    /// installed from its own ISO: always the desktop flavour), unless
    /// `--install-run` names one that exists.
    pub fn installs_published_1_0(self) -> bool {
        matches!(self, Self::MachineState10)
    }

    /// Whether the scenario boots an install of the published 1.0 that only
    /// `--install-run` can name: the newest local install, which it gets
    /// without the option, is never one. The gate passes no `--install-run`,
    /// so `cargo xtask check` refuses a cell of such a scenario.
    pub fn needs_published_1_0_run(self) -> bool {
        matches!(self, Self::Release10CacheWorkaround | Self::LateUpdateFrom10)
    }

    /// Whether `test all` runs the scenario. release-media does: it boots the
    /// real release ISO, and is reported missing until one is built.
    /// desktop-boot does not: its input, the test-release ISO, is a build of
    /// its own (its overlay, the release's, carries the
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
    /// machine-state-update, mutable-update and other-root-guard need a release
    /// build (the guard also reaches GitHub through Recipe); they run by name.
    /// mutable-update also needs a mutable install (`--mode mutable`).
    /// app-update takes a release build's manifest and downloads Firefox; it runs
    /// by name and in the gate, once per `--mode`.
    /// machine-state-1.0 downloads and installs the published 1.0 and updates
    /// it to a release build with a higher serial; it runs by name and in the
    /// gate. busybox-reproducible
    /// builds busybox three times and downloads the release's source files
    /// from GitHub; it runs by name. interrupted-change needs a mutable
    /// install (`--mode mutable`) and downloads a catalog program; it runs by
    /// name. ab-held-back and ab-lock install a catalog program through Recipe
    /// (GitHub); they run by name. session needs a desktop install made
    /// through the install screen (`--driver ui`), which the base loop never
    /// makes; it runs by name and in the gate (`testing/gate.toml`).
    /// suspend-lock needs the same install; it runs by name and in the gate.
    /// guest-session needs a desktop install (`--flavour desktop`); it runs
    /// by name.
    /// The UEFI boot chain scenarios (firmware-entry-prepopulated,
    /// shared-esp-foreign-fallback, loader-refresh*, esp-checks,
    /// boot-other-no-efivars, esp-private) need virt-fw-vars on the host, a
    /// release build or the published 1.0 from GitHub; they run by name.
    /// update-bridge installs the published 1.0 from GitHub and several 1.1
    /// media, so it needs the network and a long run; it runs by name and in
    /// the gate. channel-trust builds and runs the current recupdate with no
    /// VM; channel-compat-1.0 downloads the published 1.0 bases. Both run by
    /// name (`cargo xtask test channel-trust <distro>`). They are not forced
    /// into `test all` because they download from GitHub and build or run
    /// programs on the host; both 1.0 recupdates are static musl and run on a
    /// glibc host. cold-fetch installs the published release from the public
    /// servers: it can only run after `release publish`, so it runs by name
    /// and in the gate's `published` level. The recmcp scenarios install
    /// catalog programs from the internet, and recmcp-agent needs a key file;
    /// they run by name and in the gate. firewall needs a desktop install, and
    /// firewall-update a published release and a build above it; they run by
    /// name and in the gate. firewall-agent needs the model's key, and
    /// firewall-containers cannot run yet; both run by name. agent-mark measures a design that is
    /// not built; it runs by name.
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
                | Self::MutableUpdate
                | Self::AppUpdate
                | Self::MachineState10
                | Self::OtherRootGuard
                | Self::BusyboxReproducible
                | Self::InterruptedChange
                | Self::AbHeldBack
                | Self::AbLock
                | Self::AbOlderRoot
                | Self::AbCombine
                | Self::FirmwareEntryPrepopulated
                | Self::SharedEspForeignFallback
                | Self::LoaderRefresh
                | Self::LoaderRefreshSameVersion
                | Self::LoaderRefreshUserEntry
                | Self::EspChecks
                | Self::BootOtherNoEfivars
                | Self::EspPrivate
                | Self::Session
                | Self::GuestSession
                | Self::SuspendLock
                | Self::ChannelTrust
                | Self::ChannelCompat10
                | Self::UpdateBridge
                | Self::RecmcpMorning
                | Self::RecmcpOneRoot
                | Self::RecmcpLimits
                | Self::RecmcpEvents
                | Self::RecmcpAgent
                | Self::Firewall
                | Self::FirewallUpdate
                | Self::FirewallContainers
                | Self::FirewallAgent
                | Self::AgentMark
                | Self::AgentLook
                | Self::ColdFetch
                | Self::Container
        )
    }
}

impl std::fmt::Display for ScenarioId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}
