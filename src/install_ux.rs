//! The live ISO's install screen, the same on every variant: its parts, and the
//! names the builder that puts it together, the split pane and the tests that
//! drive it share.
//!
//! On each of [`CONSOLES`], getty starts [`LAUNCHER`] in place of login. The
//! launcher runs the split pane [`SPLIT`] with a root [`SHELL`] login shell on
//! the left and [`DOCS`] at [`DOCS_PAGE`] on the right, and becomes a [`SHELL`]
//! login shell when the screen ends. That is the only layout: there is no menu
//! or hub in front of the shell. A serial console (`ttyS*`) runs the screen only
//! when the boot-injection payload sets [`SERIAL_KEY`]`=1`. The docs are told
//! the distro's name through the flag their manifest declares; [`APPS`] are
//! commands for the shell beside the docs. Paths are relative to a layer's root.

/// Consoles whose getty starts the install screen, on every live ISO. Every
/// live medium is the base system, with no display manager; the default set,
/// and with it the desktop, is installed into the target.
pub const CONSOLES: &[&str] = &["tty1", "ttyS0"];
/// The left pane's root shell, and the login shell that takes over when the screen ends.
pub const SHELL: &str = "/bin/bash";
/// The right pane: the install guide.
pub const DOCS: &str = "install-docs";
/// The page the docs open at, the same slug on every distro.
pub const DOCS_PAGE: &str = "installation";
/// Tells the docs they are the install screen's second pane: they draw their band
/// flat and without the distro's name, so the two panes read as one screen.
pub const DOCS_PANE: &str = "--pane";
/// The helper TUI apps the live ISO carries besides the docs: commands typed in the left shell.
pub const APPS: &[&str] = &["disk-plan", "base-system", "system-setup", "boot-setup", "agent-install"];

macro_rules! bin_dir {
    () => {
        "usr/local/bin"
    };
}
/// Where each TUI app's command goes: `BIN_DIR/<app name>`.
pub const BIN_DIR: &str = bin_dir!();
/// What getty starts on an install-screen console; `--probe` prints
/// `PROBE_PREFIX<split pane path>`.
pub const LAUNCHER: &str = concat!(bin_dir!(), "/install-ux");
pub const PROBE_PREFIX: &str = "install-entrypoint-helper=";
/// The split pane, `install-split-pane`'s `install-split`, where the builder's
/// live tools install it (`usr/bin/<binary>`).
pub const SPLIT: &str = "usr/bin/install-split";
/// The `TERM` the split pane gives its panes (it is their terminal, a vt100
/// emulator); headless captures of the apps use the same.
pub const PANE_TERM: &str = "xterm-256color";
/// The boot-injection key that turns the install screen on for a serial console.
pub const SERIAL_KEY: &str = "INSTALL_UX_SERIAL";
/// Set to 1, the launcher runs the split pane's `--smoke` with its real panes instead.
pub const SMOKE_ENV: &str = "INSTALL_UX_SMOKE";
/// The line `install-split --smoke` starts its report with when both panes drew.
pub const SMOKE_OK: &str = "split-smoke:ok";
