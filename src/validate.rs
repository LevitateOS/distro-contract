//! The contract's rules, applied once when a variant loads. Each value is
//! checked by one rule of its kind and a bad value yields one violation, under
//! its `distro.toml` field path.

use std::collections::HashSet;
use std::path::{Component, Path};

use crate::error::Violation;
use crate::schema::{ConformanceContract, CONTRACT_SCHEMA_VERSION};

/// `at!(c.a.b)` is the field path `"a.b"` and a reference to the value, so the
/// path in a report is spelt by the field access itself.
macro_rules! at {
    ($root:ident . $first:ident $(. $rest:ident)*) => {
        (
            concat!(stringify!($first) $(, ".", stringify!($rest))*),
            &$root.$first $(.$rest)*,
        )
    };
}

/// A rule for one kind of value: `Err` says what the value should be.
type Rule = fn(&str) -> Result<(), String>;

struct Check<'a> {
    repo_root: &'a Path,
    variant_dir: &'a Path,
    violations: Vec<Violation>,
}

impl Check<'_> {
    fn fail(&mut self, field: impl Into<String>, message: impl Into<String>) {
        self.violations.push(Violation::new(field, message));
    }

    /// A non-empty value without surrounding whitespace that passes `rule`.
    fn value(&mut self, field: &str, value: &str, rule: Option<Rule>) -> bool {
        let problem = if value.trim().is_empty() {
            Err("must not be empty".to_string())
        } else if value != value.trim() {
            Err(format!("'{value}' has surrounding whitespace"))
        } else {
            rule.map_or(Ok(()), |rule| rule(value))
        };
        match problem {
            Ok(()) => true,
            Err(message) => {
                self.fail(field, message);
                false
            }
        }
    }

    fn name(&mut self, field: &str, value: &str) -> bool {
        self.value(field, value, None)
    }

    /// A list of distinct values, each passing `rule`.
    fn list(&mut self, field: &str, values: &[String], required: bool, rule: Option<Rule>) {
        if required && values.is_empty() {
            self.fail(field, "must list at least one value");
        }
        let mut seen = HashSet::new();
        for (index, value) in values.iter().enumerate() {
            let field = format!("{field}[{index}]");
            if self.value(&field, value, rule) && !seen.insert(value) {
                self.fail(field, format!("'{value}' is listed twice"));
            }
        }
    }

    fn relative_path(&mut self, field: &str, value: &str) -> bool {
        self.value(field, value, Some(relative_path))
    }

    /// A relative path naming a file under `base`.
    fn file_under(&mut self, field: &str, base: &Path, value: &str) {
        if self.relative_path(field, value) && !base.join(value).is_file() {
            self.fail(field, format!("no file {}", base.join(value).display()));
        }
    }

    fn repo_file(&mut self, field: &str, value: &str) {
        self.file_under(field, self.repo_root, value);
    }

    fn variant_file(&mut self, field: &str, value: &str) {
        self.file_under(field, self.variant_dir, value);
    }
}

fn only(value: &str, allowed: fn(char) -> bool, what: &str) -> Result<(), String> {
    if value.chars().all(allowed) {
        Ok(())
    } else {
        Err(format!("'{value}' is not {what}"))
    }
}

/// A relative path that stays below its base: no root, no `..`.
fn relative_path(value: &str) -> Result<(), String> {
    let below = Path::new(value)
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    if below {
        Ok(())
    } else {
        Err(format!("'{value}' must be a relative path without '..'"))
    }
}

/// `YYYY-MM-DD`: digits only, zero-padded, a real calendar date (leap years honoured).
fn calendar_date(value: &str) -> Result<(), String> {
    let wrong = || {
        format!(
            "'{value}' must be a real calendar date written YYYY-MM-DD with zero-padded digits, for example \"2027-06-30\""
        )
    };
    let parts: Vec<&str> = value.split('-').collect();
    let [year, month, day] = parts[..] else {
        return Err(wrong());
    };
    let digits = |part: &str, width: usize| {
        part.len() == width && part.bytes().all(|b| b.is_ascii_digit())
    };
    if !digits(year, 4) || !digits(month, 2) || !digits(day, 2) {
        return Err(wrong());
    }
    let (year, month, day): (u32, u32, u32) = (
        year.parse().map_err(|_| wrong())?,
        month.parse().map_err(|_| wrong())?,
        day.parse().map_err(|_| wrong())?,
    );
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(wrong()),
    };
    if (1..=month_days).contains(&day) {
        Ok(())
    } else {
        Err(wrong())
    }
}

/// A recipe name of the public catalogue: lowercase letters, digits and '-'.
fn recipe_name(value: &str) -> Result<(), String> {
    only(
        value,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-',
        "a recipe name (lowercase letters, digits and '-')",
    )
}

fn os_id(value: &str) -> Result<(), String> {
    only(
        value,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_',
        "lowercase letters, digits and '_'",
    )
}

/// The variant's marks, beside `distro.toml`, carried by every variant
/// (24px, and the 16px micro mark) in ink for a light surface and in paper for
/// a dark one. Each is (the rootfs recipe's input, the file).
pub const BRANDING_LOGOS: [(&str, &str); 4] = [
    ("logo_ink", "branding/logo-ink.svg"),
    ("logo_paper", "branding/logo-paper.svg"),
    ("logo_micro_ink", "branding/logo-micro-ink.svg"),
    ("logo_micro_paper", "branding/logo-micro-paper.svg"),
];

/// The variant's wallpapers (3840x2160 JPEGs), carried by desktop variants.
pub const BRANDING_WALLPAPERS: [(&str, &str); 2] = [
    ("wallpaper_light", "branding/wallpaper-light.jpg"),
    ("wallpaper_dark", "branding/wallpaper-dark.jpg"),
];

/// Every branding file of a desktop variant (wallpapers + logos).
pub const BRANDING: [(&str, &str); 6] = [
    ("wallpaper_light", "branding/wallpaper-light.jpg"),
    ("wallpaper_dark", "branding/wallpaper-dark.jpg"),
    ("logo_ink", "branding/logo-ink.svg"),
    ("logo_paper", "branding/logo-paper.svg"),
    ("logo_micro_ink", "branding/logo-micro-ink.svg"),
    ("logo_micro_paper", "branding/logo-micro-paper.svg"),
];

/// The branding files required for a variant: logos always, plus wallpapers
/// when `has_desktop` is true.
pub fn branding_files(has_desktop: bool) -> &'static [(&'static str, &'static str)] {
    if has_desktop {
        &BRANDING
    } else {
        &BRANDING_LOGOS
    }
}

/// Every rule, over the whole contract.
pub(crate) fn validate(
    c: &ConformanceContract,
    repo_root: &Path,
    variant_dir: &Path,
) -> Vec<Violation> {
    let mut ck = Check {
        repo_root,
        variant_dir,
        violations: Vec::new(),
    };

    if c.schema_version != CONTRACT_SCHEMA_VERSION {
        ck.fail(
            "schema_version",
            format!("must be {CONTRACT_SCHEMA_VERSION}, got {}", c.schema_version),
        );
    }

    for (field, value) in [at!(c.identity.os_name), at!(c.identity.os_version)] {
        ck.name(field, value);
    }
    let (field, value) = at!(c.identity.os_id);
    ck.value(field, value, Some(os_id));
    if c.identity.release_serial == 0 {
        ck.fail(
            "identity.release_serial",
            "must be a whole number from 1; raise it by one for every release".to_string(),
        );
    }
    let notes = &c.identity.release_notes;
    if !notes.starts_with("https://") || notes.contains(char::is_whitespace) || notes.contains('"') {
        ck.fail(
            "identity.release_notes",
            format!("must be the https:// URL of this release's notes, got {notes:?}"),
        );
    }
    for (field, url) in [
        ("identity.home_url", &c.identity.home_url),
        ("identity.bug_report_url", &c.identity.bug_report_url),
        ("identity.support_url", &c.identity.support_url),
    ] {
        if let Some(url) = url {
            if !url.starts_with("https://") || url.contains(char::is_whitespace) || url.contains('"') {
                ck.fail(field, format!("must be an https:// URL, got {url:?}"));
            }
        }
    }

    // A typo here would silently mean no support warnings ever, so it is refused.
    if let Some(end) = &c.identity.support_end {
        if let Err(message) = calendar_date(end) {
            ck.fail("identity.support_end", message);
        }
    }

    check_look(&mut ck, c);
    check_kernel(&mut ck, c);
    for (_, file) in branding_files(c.profile.has_desktop()) {
        ck.variant_file(file, file);
    }
    check_sources(&mut ck, c);
    check_default_set(&mut ck, c);
    check_categories(&mut ck, c);
    ck.violations
}

fn check_kernel(ck: &mut Check, c: &ConformanceContract) {
    let Some(from) = &c.kernel_from else {
        ck.variant_file("kconfig", "kconfig");
        return;
    };
    if !ck.name("kernel_from", from) {
        return;
    }
    if from.contains(['/', '\\']) || from == "." || from == ".." {
        ck.fail("kernel_from", format!("'{from}' must be a plain variant id"));
        return;
    }
    let self_id = ck.variant_dir.file_name().and_then(|n| n.to_str());
    if self_id == Some(from.as_str()) {
        ck.fail("kernel_from", format!("'{from}' must not name the variant itself"));
        return;
    }
    let target_manifest = ck.repo_root.join("distro/variants").join(from).join("distro.toml");
    if !target_manifest.is_file() {
        ck.fail(
            "kernel_from",
            format!("no variant '{from}' (missing {})", target_manifest.display()),
        );
        return;
    }
    let Ok(text) = std::fs::read_to_string(&target_manifest) else {
        ck.fail("kernel_from", format!("could not read {}", target_manifest.display()));
        return;
    };
    let Ok(target) = toml::from_str::<ConformanceContract>(&text) else {
        ck.fail("kernel_from", format!("could not parse {}", target_manifest.display()));
        return;
    };
    if target.kernel_from.is_some() {
        ck.fail(
            "kernel_from",
            format!("'{from}' already sets kernel_from; do not chain kernel_from"),
        );
    }
    if target.profile.kernel_line != c.profile.kernel_line {
        ck.fail(
            "kernel_from",
            format!(
                "kernel_line '{}' does not match '{from}' kernel_line '{}'",
                c.profile.kernel_line.as_str(),
                target.profile.kernel_line.as_str()
            ),
        );
    }
}


fn check_look(ck: &mut Check, c: &ConformanceContract) {
    for (mode, p) in [("light", &c.look.light), ("dark", &c.look.dark)] {
        let colours: [(&str, &String); 15] = [
            ("surface", &p.surface),
            ("surface_raised", &p.surface_raised),
            ("surface_sunken", &p.surface_sunken),
            ("text", &p.text),
            ("text_secondary", &p.text_secondary),
            ("text_muted", &p.text_muted),
            ("rule", &p.rule),
            ("hairline", &p.hairline),
            ("accent", &p.accent),
            ("highlight", &p.highlight),
            ("band", &p.band),
            ("on_band", &p.on_band),
            ("ok", &p.ok),
            ("warn", &p.warn),
            ("bad", &p.bad),
        ];
        for (key, value) in colours {
            let hex = value.len() == 7
                && value.starts_with('#')
                && value[1..].bytes().all(|b| b.is_ascii_hexdigit());
            if !hex {
                ck.fail(format!("look.{mode}.{key}"), format!("must be # and six hex digits, got {value:?}"));
            }
        }
    }
}

/// The default set names group recipes the public catalogue has.
fn check_default_set(ck: &mut Check, c: &ConformanceContract) {
    let (field, recipes) = at!(c.desktop.recipes);
    ck.list(field, recipes, true, Some(recipe_name));
    for (index, name) in recipes.iter().enumerate() {
        if recipe_name(name).is_ok() && !name.is_empty() {
            ck.repo_file(&format!("{field}[{index}]"), &format!("recipes/{name}.rhai"));
        }
    }
}

/// Every recipe of the default set is in exactly one category, and a category
/// names only recipes of the default set.
fn check_categories(ck: &mut Check, c: &ConformanceContract) {
    let categories = &c.desktop.categories;
    if categories.is_empty() {
        ck.fail("desktop.categories", "must list at least one category ([[desktop.categories]] with a name and recipes)");
    }
    let mut names = HashSet::new();
    let mut placed: Vec<(&str, &str)> = Vec::new();
    for (index, category) in categories.iter().enumerate() {
        let field = format!("desktop.categories[{index}]");
        if ck.value(&format!("{field}.name"), &category.name, Some(recipe_name))
            && !names.insert(category.name.as_str())
        {
            ck.fail(format!("{field}.name"), format!("'{}' is listed twice", category.name));
        }
        if category.recipes.is_empty() {
            ck.fail(format!("{field}.recipes"), "must list at least one recipe");
        }
        for (at, recipe) in category.recipes.iter().enumerate() {
            let field = format!("{field}.recipes[{at}]");
            if !c.desktop.recipes.contains(recipe) {
                ck.fail(field, format!("'{recipe}' is not in [desktop].recipes; list it there or remove it from the category"));
            } else if let Some((first, _)) = placed.iter().find(|(_, r)| r == recipe) {
                ck.fail(field, format!("'{recipe}' is already in the category '{first}'; each recipe is in exactly one category"));
            } else {
                placed.push((category.name.as_str(), recipe.as_str()));
            }
        }
    }
    let missing: Vec<&str> = c
        .desktop
        .recipes
        .iter()
        .map(String::as_str)
        .filter(|recipe| !placed.iter().any(|(_, r)| r == recipe))
        .collect();
    if !missing.is_empty() {
        ck.fail(
            "desktop.categories",
            format!("{} of [desktop].recipes are in no category: {}; add each to one [[desktop.categories]]", missing.len(), missing.join(", ")),
        );
    }
}

fn check_sources(ck: &mut Check, c: &ConformanceContract) {
    let (field, script) = at!(c.sources.rootfs_source.recipe_script);
    ck.repo_file(field, script);

    let (field, preseed) = at!(c.sources.rootfs_source.preseed_recipe_script);
    ck.repo_file(field, preseed);
    let (field, preseed) = at!(c.desktop.preseed_recipe_script);
    ck.repo_file(field, preseed);
    if c.profile.has_desktop() {
        match &c.desktop.apps_build_preseed_recipe_script {
            Some(preseed) => ck.repo_file("desktop.apps_build_preseed_recipe_script", preseed),
            None => ck.fail(
                "desktop.apps_build_preseed_recipe_script",
                "required when profile.desktop is not 'none'",
            ),
        }
        match &c.desktop.apps_build_root_recipe_script {
            Some(root) => ck.repo_file("desktop.apps_build_root_recipe_script", root),
            None => ck.fail(
                "desktop.apps_build_root_recipe_script",
                "required when profile.desktop is not 'none'",
            ),
        }
    } else {
        if let Some(preseed) = &c.desktop.apps_build_preseed_recipe_script {
            ck.repo_file("desktop.apps_build_preseed_recipe_script", preseed);
        }
        if let Some(root) = &c.desktop.apps_build_root_recipe_script {
            ck.repo_file("desktop.apps_build_root_recipe_script", root);
        }
    }
    if let Some(script) = &c.desktop.display_server_recipe_script {
        ck.repo_file("desktop.display_server_recipe_script", script);
    }

    let (field, base) = at!(c.sources.rootfs_source.base);
    let upstream = base.upstream(c.profile.packages);
    match (c.profile.packages, upstream) {
        (distro_profile::PackageBackend::Rpm, crate::schema::PackageUpstream::Alpine) => {
            ck.fail(
                format!("{field}.upstream"),
                "upstream 'alpine' requires profile.packages = 'apk'",
            );
        }
        (
            distro_profile::PackageBackend::Apk,
            crate::schema::PackageUpstream::Fedora | crate::schema::PackageUpstream::Rocky,
        ) => {
            ck.fail(
                format!("{field}.upstream"),
                format!("upstream '{}' requires profile.packages = 'rpm'", upstream.as_str()),
            );
        }
        _ => {}
    }
    let release = format!("{field}.release");
    if ck.name(&release, &base.release) {
        match upstream {
            crate::schema::PackageUpstream::Fedora => {
                if !base.release.parse::<u32>().is_ok_and(|n| n > 0) {
                    ck.fail(release, "must be a Fedora release number (e.g. '45')");
                }
            }
            crate::schema::PackageUpstream::Rocky => {
                let valid = base
                    .release
                    .split_once('.')
                    .is_some_and(|(major, minor)| {
                        major.parse::<u32>().is_ok_and(|m| m >= 10)
                            && minor.parse::<u32>().is_ok()
                    });
                if !valid {
                    ck.fail(release, "must be a Rocky Linux minor release (e.g. '10.2')");
                }
            }
            crate::schema::PackageUpstream::Alpine => {}
        }
    }
    ck.variant_file(&format!("{field}.signing_key"), &base.signing_key);
    ck.list(&format!("{field}.packages"), &base.packages, true, None);
}
