# distro-contract

The variant contract of LevitateOS and AcornOS: the schema of
`distro/variants/<id>/distro.toml`, its loader and rules, and checks of built
artifacts against it.

A variant directory holds `distro.toml`, the options of its kernel line
`kconfig` (applied after `_shared/kconfig`) and, under `keys/`, the public key
its package repository (Fedora's RPM key, Alpine's APK key) signs packages
with. Nothing here signs anything of ours. The Rust types in
`schema.rs` are the TOML shape (`deny_unknown_fields`): adding a field means
adding it to the type and the file.

## Public API

- `load(repo_root, distro_id) -> Result<Variant, LoadError>`: reads
  `distro.toml` once, validates every rule in one pass (each bad value is one
  `Violation` under its field path, such as `live.services[1]`). It
  derives the names that follow from the ids (`identity.iso_label` = `os_id`
  in capitals, `identity.default_hostname` = `os_id`, `identity.login_prompt`
  = `<os_id> login:`, and
  `contract.artifacts`: `<os_id>-x86_64-<product>.iso`, the live UKIs by role,
  `filesystem.erofs`, ...), so no file spells them. There is no unvalidated
  load.
- `registry`: `ProductId` (test-base-rootfs, test-live-ssh, test-install-base,
  release, test-release, test-installed-boot; test-release is the release's
  parts with the test initramfs, `parts_product()`) and `ScenarioId`
  (build-preflight, test-live-ssh, test-install-base, install,
  test-installed-boot, automated-login, runtime, other-root, desktop-boot,
  login, release-media, busybox-reproducible, cold-fetch and the update and machine-state
  scenarios), the
  products and scenarios every variant has, each
  named once with its title, parent, release flag, inputs and order. The builder, xtask and install-tests name none of their own.
- `contract.live`, `contract.installed`: what the variant adds to the shared
  lists; `live_tools()` and `installed_tools()` give the whole lists. No live
  service is in the contract: release media start no sshd, and test media
  enable it through their test tree (distro-builder's `TEST_SERVICES`).
- `contract.profile`: the variant's `[profile]` (`distro_profile::Profile`,
  re-exported as `profile`): package backend, init system, libc, privilege
  tool, desktop and kernel line. Every live tool is built for the libc. The
  builder writes the profile into the image's `/etc/os-release` as `REC_*`
  fields for the tools on the target.
- `contract.desktop`: the default software set (`recipes`) and its
  `[[desktop.categories]]`, which cut it into the release's downloadable
  package parts; every recipe is in exactly one category.
- `Variant { id, repo_root, dir, manifest, contract }`, with
  `Variant::path(rel)` for files beside `distro.toml`.
- `distro_ids(repo_root)`: the directories under `distro/variants` that hold a
  `distro.toml`.
- `validate_build_runtime(&Variant, &BuildRuntimeArtifacts)` and
  `validate_live_boot_runtime(&ConformanceContract, &LiveBootRuntimeArtifacts)`:
  checks of built artifacts (the kernel bundle's files, whose pin the kernel
  recipe checks;
  test-live-ssh SSH, live services, locale and merged-/usr wiring), returning `Vec<Violation>`.
- `schema::*`: `ConformanceContract` and its parts; `CONTRACT_SCHEMA_VERSION`
  (`13`). `[desktop]` names the default software set (`recipes`, group recipes
  of `recipes/` installed through Recipe during the installation) and what
  those recipes and the desktop apps are locked and built from; no image
  carries them.
- `install_ux`: the live install screen, the same on every variant: a root
  shell on the left, the installation guide on the right, and the helper apps
  `disk-plan`, `base-system` and `system-setup` as commands for the shell. It
  also names the paths and names the builder, the split pane and the install
  tests share.
- `BASE_TOOLS` and `BASE_DESKTOP_APP_FILES`: recab, and the program and polkit
  policy of the recab app and of the Updater app. Every system's base carries
  them, on both install modes, so every update replaces them. recab works only
  on an A/B system.
- `AB_DESKTOP_APP_FILES`: the files of the recab desktop app. Its launcher and
  icon (`mode_only_app_files`) are what the release medium carries and
  `recsetup`'s A/B boot step copies into the target, so only an A/B install
  shows the app.
- `MUTABLE_DESKTOP_APP_FILES`: the files of the Updater desktop app. Its launcher
  and icon are what the release medium carries and `recsetup`'s mutable boot
  step copies into the target, so only a mutable install shows the app.
- On a base-flavour system (no desktop), `recab-gui` and `updater-gui` are in
  `/usr/bin` without Qt and cannot start; with no launcher nothing offers them,
  so they are harmless.

`release` owns the release set's manifest (`release-set.json`): what a system
part built, which the combiner verifies and the ISO carries. See [the release format](docs/releases.md).
