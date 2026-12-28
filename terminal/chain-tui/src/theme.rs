#[cfg(windows)]
use chain_vault::catalog::TerminalPreference;
use opentui::style::{Attributes, Color, Style};
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub preset: usize,
    pub light: bool,
    system: bool,
    pub depth: Depth,
}
/// The colour depth the terminal advertises, resolved like the Swift TUI:
/// nonempty NO_COLOR, CLICOLOR=0 (unless forced) and TERM=dumb disable colour;
/// COLORTERM truecolor/24bit or a terminfo `*-direct` TERM select 24-bit;
/// a TERM containing `256color` selects 256 colours; anything else gets 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    None,
    Ansi16,
    Ansi256,
    True,
}
impl Depth {
    pub fn detect(var: impl Fn(&str) -> Option<String>) -> Self {
        let set = |key: &str| var(key).filter(|v| !v.is_empty());
        let enabled = |key: &str| {
            set(key).is_some_and(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false"))
        };
        if set("NO_COLOR").is_some() {
            return Self::None;
        }
        let forced = enabled("FORCE_COLOR") || enabled("CLICOLOR_FORCE");
        if !forced && var("CLICOLOR").as_deref() == Some("0") {
            return Self::None;
        }
        let term = var("TERM").unwrap_or_default().to_ascii_lowercase();
        let colorterm = var("COLORTERM").unwrap_or_default().to_ascii_lowercase();
        if term == "dumb" {
            Self::None
        } else if colorterm.contains("truecolor") || colorterm.contains("24bit") || direct(&term) {
            Self::True
        } else if term.contains("256color") {
            Self::Ansi256
        } else {
            Self::Ansi16
        }
    }
}
/// terminfo direct-colour entries: `<family>-direct` or `<family>-direct<N>`.
fn direct(term: &str) -> bool {
    let mut parts = term.rsplit('-');
    let last = parts.next().unwrap_or_default();
    parts.next().is_some_and(|family| !family.is_empty())
        && last
            .strip_prefix("direct")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}
/// The nearest xterm-256 colour (6×6×6 cube or 24-step grey ramp).
pub fn palette_index(r: u8, g: u8, b: u8) -> u8 {
    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let level = |c: u8| {
        (0..6)
            .min_by_key(|i| (i32::from(LEVELS[*i]) - i32::from(c)).abs())
            .unwrap()
    };
    let (cr, cg, cb) = (level(r), level(g), level(b));
    let cube = (LEVELS[cr], LEVELS[cg], LEVELS[cb]);
    let grey_step = ((u32::from(r) + u32::from(g) + u32::from(b)) / 3)
        .saturating_sub(3)
        .min(237)
        / 10;
    let grey = 8 + 10 * grey_step as u8;
    let distance = |(x, y, z): (u8, u8, u8)| {
        [(x, r), (y, g), (z, b)]
            .iter()
            .map(|(a, b)| (i32::from(*a) - i32::from(*b)).pow(2))
            .sum::<i32>()
    };
    if distance((grey, grey, grey)) < distance(cube) {
        232 + grey_step as u8
    } else {
        16 + 36 * cr as u8 + 6 * cg as u8 + cb as u8
    }
}
/// The bright ANSI colour with the accent's hue, for 16-colour terminals.
/// Hue ranges keep amber yellow and rose magenta (never error-like red).
fn bright(r: u8, g: u8, b: u8) -> Color {
    let (r, g, b) = (f64::from(r), f64::from(g), f64::from(b));
    let (max, min) = (r.max(g).max(b), r.min(g).min(b));
    if max - min < 24. {
        return Color::BRIGHT_WHITE;
    }
    let hue = if max == r {
        60. * ((g - b) / (max - min))
    } else if max == g {
        60. * ((b - r) / (max - min)) + 120.
    } else {
        60. * ((r - g) / (max - min)) + 240.
    }
    .rem_euclid(360.);
    match hue {
        h if !(15. ..340.).contains(&h) => Color::BRIGHT_RED,
        h if h < 70. => Color::BRIGHT_YELLOW,
        h if h < 160. => Color::BRIGHT_GREEN,
        h if h < 200. => Color::BRIGHT_CYAN,
        h if h < 260. => Color::BRIGHT_BLUE,
        _ => Color::BRIGHT_MAGENTA,
    }
}
pub const PRESETS: [(&str, (u8, u8, u8)); 2] = [("18K", (229, 196, 91)), ("999", (195, 200, 208))];

fn system_light() -> bool {
    static LIGHT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LIGHT.get_or_init(|| {
        #[cfg(target_os = "macos")]
        if let Ok(result) = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
        {
            return !result.stdout.starts_with(b"Dark");
        }
        std::env::var("COLORFGBG")
            .ok()
            .and_then(|s| s.rsplit(';').next()?.parse::<u8>().ok())
            .is_some_and(|n| matches!(n, 7 | 15))
    })
}
/// A private terminal preference file under `CHAIN_HOME` (or Application
/// Support). Preferences never hold credential data.
#[cfg(unix)]
fn preference_file(name: &str) -> Option<std::path::PathBuf> {
    data_folder().map(|root| root.join(name))
}
/// Chain's data folder: `CHAIN_HOME`, or Application Support. The helper keeps
/// its audit log here too, and refuses it unless it is owner-only.
#[cfg(unix)]
fn data_folder() -> Option<std::path::PathBuf> {
    let root = match std::env::var_os("CHAIN_HOME") {
        Some(home) => std::path::PathBuf::from(home),
        None => std::path::PathBuf::from(std::env::var_os("HOME")?)
            .join("Library/Application Support/Chain"),
    };
    root.is_absolute().then_some(root)
}
/// Tighten an existing data folder that others can read, so the helper can
/// start. Earlier builds created it with the default umask.
#[cfg(unix)]
pub fn secure_data_folder() {
    if let Some(folder) = data_folder() {
        make_private(&folder);
    }
}
/// Only a real directory owned by this user with group or other bits set is
/// changed; tightening an owned folder never widens access. Symlinks and
/// folders owned by someone else are left alone (the helper then reports it).
#[cfg(unix)]
fn repair_needed(is_symlink: bool, is_dir: bool, owner: u32, mode: u32, me: u32) -> bool {
    !is_symlink && is_dir && owner == me && mode & 0o077 != 0
}
#[cfg(unix)]
fn make_private(folder: &std::path::Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(metadata) = std::fs::symlink_metadata(folder) else {
        return false;
    };
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    let file_type = metadata.file_type();
    repair_needed(
        file_type.is_symlink(),
        file_type.is_dir(),
        metadata.uid(),
        metadata.mode(),
        me,
    ) && std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).is_ok()
}
/// Saved appearance: a private file holding only an accent name and mode.
#[cfg(unix)]
fn appearance_file() -> Option<std::path::PathBuf> {
    preference_file("terminal-appearance.json")
}
/// The preference folder is also the helper's audit folder, which must stay
/// private (owner-only); a folder created with the default umask would make
/// every helper start fail its audit check.
#[cfg(unix)]
fn create_private_directory(directory: &std::path::Path) -> bool {
    use std::os::unix::fs::DirBuilderExt;
    if directory.is_dir() {
        make_private(directory);
        return true;
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .is_ok()
}
/// Write a preference atomically with owner-only permissions.
#[cfg(unix)]
fn write_preference(path: &std::path::Path, body: &str) -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(directory) = path.parent() else {
        return false;
    };
    if !create_private_directory(directory) {
        return false;
    }
    let temporary = path.with_extension("json.tmp");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(body.as_bytes())
                .and_then(|_| file.sync_all())
        });
    written.is_ok() && std::fs::rename(&temporary, path).is_ok()
}
pub const IDLE_CHOICES: &[u64] = if cfg!(any(debug_assertions, feature = "development")) {
    &[60, 120, 300, 600, 900, 1800, 3600]
} else {
    &[60, 120, 300, 600, 900, 1800]
};

pub fn idle_timeout() -> std::time::Duration {
    #[cfg(windows)]
    if let Ok(bytes) = TerminalPreference::Idle.read() {
        if let Some(&seconds) = IDLE_CHOICES
            .iter()
            .find(|n| n.to_string().as_bytes() == bytes)
        {
            return std::time::Duration::from_secs(seconds);
        }
    }
    #[cfg(unix)]
    if let Some(path) = preference_file("terminal-idle.json") {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        match file {
            Ok(file) => {
                let mut raw = String::new();
                if file.metadata().is_ok_and(|m| {
                    m.is_file() && m.nlink() == 1 && m.mode() & 0o077 == 0
                        // SAFETY: getuid takes no arguments.
                        && m.uid() == unsafe { libc::getuid() }
                }) && file.take(5).read_to_string(&mut raw).is_ok()
                {
                    if let Some(&seconds) = IDLE_CHOICES.iter().find(|n| n.to_string() == raw) {
                        return std::time::Duration::from_secs(seconds);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && IDLE_CHOICES.contains(&3600) => {
                return std::time::Duration::from_secs(3600);
            }
            _ => {}
        }
    }
    std::time::Duration::from_secs(300)
}

#[cfg(unix)]
pub fn set_idle_timeout(seconds: u64) -> bool {
    IDLE_CHOICES.contains(&seconds)
        && preference_file("terminal-idle.json")
            .is_some_and(|p| write_preference(&p, &seconds.to_string()))
}

#[cfg(windows)]
pub fn set_idle_timeout(seconds: u64) -> bool {
    IDLE_CHOICES.contains(&seconds)
        && TerminalPreference::Idle
            .save(seconds.to_string().as_bytes())
            .is_ok()
}

/// The last vault opened in the terminal: its UUID only, no name.
#[cfg(unix)]
pub fn saved_vault() -> Option<String> {
    let bytes = std::fs::read(preference_file("terminal-vault.json")?).ok()?;
    if bytes.len() > 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if value.get("version")?.as_u64()? != 1 {
        return None;
    }
    value
        .get("vault")
        .and_then(|v| v.as_str())
        .filter(|id| chain_engine::wire::valid_uuid(id))
        .map(str::to_ascii_lowercase)
}
#[cfg(unix)]
pub fn remember_vault(id: &str) -> bool {
    preference_file("terminal-vault.json").is_some_and(|path| {
        write_preference(
            &path,
            &serde_json::json!({"version": 1, "vault": id.to_ascii_lowercase()}).to_string(),
        )
    })
}
#[cfg(not(any(unix, windows)))]
fn appearance_file() -> Option<std::path::PathBuf> {
    None
}

impl Theme {
    /// The saved accent and mode, or the defaults. Never fails startup.
    pub fn load() -> Self {
        let mut theme = Self::new();
        #[cfg(not(windows))]
        let bytes = appearance_file()
            .and_then(|path| std::fs::read(path).ok())
            .filter(|bytes| bytes.len() <= 1024);
        #[cfg(windows)]
        let bytes = TerminalPreference::Appearance.read().ok();
        let saved =
            bytes.and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        if let Some(saved) = saved {
            #[cfg(windows)]
            if saved["version"].as_u64() != Some(1)
                || !matches!(saved["accent"].as_str(), Some("18K" | "999" | "Silver"))
                || !saved
                    .get("light")
                    .is_some_and(|v| v.is_boolean() || v.is_null())
            {
                return theme;
            }
            theme.preset = usize::from(matches!(saved["accent"].as_str(), Some("999" | "Silver")));
            if let Some(light) = saved.get("light").and_then(|l| l.as_bool()) {
                theme.system = false;
                theme.light = light;
            }
        }
        theme
    }
    /// Persist the accent and mode atomically with owner-only permissions.
    #[cfg(any(unix, windows))]
    pub fn save(self) -> bool {
        let body = serde_json::json!({"version": 1, "accent": PRESETS[self.preset].0, "light": (!self.system).then_some(self.light)}).to_string();
        #[cfg(windows)]
        return TerminalPreference::Appearance.save(body.as_bytes()).is_ok();
        #[cfg(unix)]
        appearance_file().is_some_and(|path| write_preference(&path, &body))
    }
    #[cfg(not(any(unix, windows)))]
    pub fn save(self) -> bool {
        false
    }
    pub fn mode(self) -> usize {
        if self.system {
            0
        } else if self.light {
            1
        } else {
            2
        }
    }
    pub fn set_mode(&mut self, mode: usize) {
        self.system = mode == 0;
        self.light = if self.system {
            system_light()
        } else {
            mode == 1
        };
    }
    pub fn new() -> Self {
        Self {
            preset: 0,
            light: system_light(),
            system: true,
            depth: Depth::detect(|key| std::env::var(key).ok()),
        }
    }
    /// No terminal colour at all (NO_COLOR, CLICOLOR=0, TERM=dumb).
    pub fn no_color(self) -> bool {
        self.depth == Depth::None
    }
    /// 16-colour terminals keep the terminal's own background and text
    /// colours; accents are bold bright hues and selection is reverse video.
    pub fn basic(self) -> bool {
        matches!(self.depth, Depth::None | Depth::Ansi16)
    }
    /// A 24-bit colour, reduced to what the terminal advertises.
    fn rgb(self, r: u8, g: u8, b: u8) -> Color {
        match self.depth {
            Depth::True => Color::rgb(r, g, b),
            Depth::Ansi256 => Color::indexed(palette_index(r, g, b)),
            _ => bright(r, g, b),
        }
    }
    pub fn danger(self) -> Color {
        if self.basic() {
            Color::DEFAULT_FOREGROUND
        } else if self.light {
            self.rgb(179, 38, 54)
        } else {
            self.rgb(255, 143, 143)
        }
    }
    pub fn trash_selected(self) -> Style {
        if self.basic() {
            self.selected(true)
        } else {
            Style::default()
                .fg(self.rgb(255, 255, 255))
                .bg(self.rgb(175, 0, 0))
        }
    }
    pub fn canvas(self) -> Style {
        if self.basic() {
            Style::default()
        } else {
            Style::default()
                .bg(if self.light {
                    self.rgb(250, 250, 250)
                } else {
                    self.rgb(8, 9, 11)
                })
                .fg(if self.light {
                    self.rgb(23, 24, 27)
                } else {
                    self.rgb(231, 233, 237)
                })
        }
    }
    pub fn panel(self) -> Style {
        if self.basic() {
            self.canvas()
        } else {
            self.canvas().bg(if self.light {
                self.rgb(255, 255, 255)
            } else {
                self.rgb(21, 22, 25)
            })
        }
    }
    pub fn accent(self) -> Style {
        if self.no_color() {
            Style::default().add(Attributes::BOLD)
        } else if self.depth == Depth::Ansi16 {
            let (r, g, b) = PRESETS[self.preset].1;
            Style::default().fg(bright(r, g, b)).add(Attributes::BOLD)
        } else {
            let (mut r, mut g, mut b) = if self.light {
                [(115, 88, 25), (80, 88, 100)][self.preset]
            } else {
                PRESETS[self.preset].1
            };
            let surface = self.panel().bg.unwrap();
            let background = luminance(surface.r, surface.g, surface.b);
            for _ in 0..20 {
                let ink = self.rgb(r, g, b);
                if contrast(luminance(ink.r, ink.g, ink.b), background) >= 4.5 {
                    break;
                }
                let shift = |c: u8| {
                    if self.light {
                        c.saturating_sub(13)
                    } else {
                        c.saturating_add(13)
                    }
                };
                (r, g, b) = (shift(r), shift(g), shift(b));
            }
            Style::default().fg(self.rgb(r, g, b))
        }
    }
    pub fn muted(self) -> Style {
        if self.basic() {
            Style::default()
        } else {
            Style::default().fg(if self.light {
                self.rgb(96, 101, 110)
            } else {
                self.rgb(157, 163, 173)
            })
        }
    }
    pub fn selected(self, active: bool) -> Style {
        if self.basic() {
            Style::default().add(if active {
                Attributes::INVERSE | Attributes::BOLD
            } else {
                Attributes::BOLD
            })
        } else {
            let fill = self.accent().fg.unwrap();
            self.canvas()
                .bg(if active {
                    fill
                } else if self.light {
                    self.rgb(215, 215, 215)
                } else {
                    self.rgb(68, 68, 68)
                })
                .fg(if active {
                    if luminance(fill.r, fill.g, fill.b) > 0.179 {
                        self.rgb(0, 0, 0)
                    } else {
                        self.rgb(255, 255, 255)
                    }
                } else if self.light {
                    Color::BLACK
                } else {
                    Color::BRIGHT_WHITE
                })
        }
    }
    pub fn widgets(self) -> opentui::theme::Theme {
        let mut palette = opentui::theme::Theme::terminal();
        let fg = self.canvas().fg.unwrap_or(Color::DEFAULT_FOREGROUND);
        let bg = self.canvas().bg.unwrap_or(Color::DEFAULT_BACKGROUND);
        let surface = self.panel().bg.unwrap_or(bg);
        let accent = if self.basic() {
            fg
        } else {
            self.accent().fg.unwrap_or(fg)
        };
        let selected = self.selected(true);
        palette.background = bg;
        palette.surface = surface;
        palette.foreground = fg;
        palette.muted = self.muted().fg.unwrap_or(fg);
        palette.accent = accent;
        palette.border = palette.muted;
        palette.focus = accent;
        palette.highlight_bg = selected.bg.unwrap_or(bg);
        palette.highlight_fg = selected.fg.unwrap_or(fg);
        palette.selection_bg = palette.highlight_bg;
        palette.selection_fg = palette.highlight_fg;
        palette.input_bg = bg;
        palette.input_focused_bg = surface;
        palette.cursor = accent;
        palette.track = surface;
        palette.thumb = accent;
        palette
    }
}

fn luminance(r: u8, g: u8, b: u8) -> f64 {
    fn linear(c: u8) -> f64 {
        let n = f64::from(c) / 255.;
        if n <= 0.04045 {
            n / 12.92
        } else {
            ((n + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
}

fn contrast(a: f64, b: f64) -> f64 {
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}
#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn the_shared_data_folder_is_created_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chain-theme-{}", std::process::id()));
        let folder = root.join("Library/Application Support/Chain");
        assert!(super::create_private_directory(&folder));
        let mode = std::fs::metadata(&folder).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "the helper refuses an audit folder others can read"
        );
        assert!(
            super::create_private_directory(&folder),
            "an existing folder is accepted"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn an_owned_folder_others_can_read_is_tightened_but_symlinks_are_not() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chain-repair-{}", std::process::id()));
        let folder = root.join("Chain");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(super::create_private_directory(&folder));
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&folder), 0o700, "an existing 0755 folder is repaired");
        let target = root.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.join("linked");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!super::make_private(&link));
        assert_eq!(mode(&target), 0o755, "a symlinked folder is never changed");
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn only_owned_real_directories_with_open_bits_are_repaired() {
        assert!(super::repair_needed(false, true, 501, 0o40755, 501));
        assert!(
            !super::repair_needed(false, true, 501, 0o40700, 501),
            "already private"
        );
        assert!(
            !super::repair_needed(false, true, 0, 0o40755, 501),
            "owned by someone else"
        );
        assert!(
            !super::repair_needed(true, false, 501, 0o120755, 501),
            "a symlink"
        );
        assert!(
            !super::repair_needed(false, false, 501, 0o100644, 501),
            "not a directory"
        );
    }

    use super::*;
    #[test]
    fn chain_default_has_readable_neutral_surfaces_and_terminal_fallbacks() {
        assert_eq!(PRESETS[Theme::new().preset].0, "18K");
        // Check the emitted (including quantized) colours, not just source RGB.
        let luminance_of = |c: Color| luminance(c.r, c.g, c.b);
        for light in [false, true] {
            for depth in [Depth::True, Depth::Ansi256] {
                let theme = Theme {
                    system: false,
                    preset: 0,
                    light,
                    depth,
                };
                for foreground in [theme.canvas().fg, theme.muted().fg, theme.accent().fg] {
                    for background in [theme.canvas().bg, theme.panel().bg] {
                        assert!(
                            contrast(
                                luminance_of(foreground.unwrap()),
                                luminance_of(background.unwrap())
                            ) >= 4.5
                        );
                    }
                }
                for active in [false, true] {
                    let selection = theme.selected(active);
                    assert!(
                        contrast(
                            luminance_of(selection.fg.unwrap()),
                            luminance_of(selection.bg.unwrap())
                        ) >= 4.5
                    );
                }
            }
        }
        let basic = Theme {
            system: false,
            preset: 0,
            light: false,
            depth: Depth::Ansi16,
        };
        assert_eq!(basic.accent().fg, Some(Color::BRIGHT_YELLOW));
        assert_eq!(basic.canvas().bg, None);
    }
    #[test]
    fn presets_keep_text_readable_in_both_appearances_and_without_color() {
        for preset in 0..PRESETS.len() {
            for light in [false, true] {
                let theme = Theme {
                    system: false,
                    preset,
                    light,
                    depth: Depth::True,
                };
                let accent = theme.accent().fg.unwrap();
                let (ar, ag, ab) = (accent.r, accent.g, accent.b);
                assert!(
                    contrast(
                        luminance(ar, ag, ab),
                        if light { 1. } else { luminance(22, 22, 31) }
                    ) >= 4.5
                );
                let ink = theme.selected(true).fg.unwrap();
                let text = luminance(ink.r, ink.g, ink.b);
                assert!(contrast(luminance(ar, ag, ab), text) >= 4.5);
                let monochrome = Theme {
                    depth: Depth::None,
                    ..theme
                };
                assert_eq!(monochrome.canvas().bg, None);
                assert_eq!(monochrome.selected(true).bg, None);
                assert!(monochrome
                    .selected(true)
                    .attributes
                    .contains(Attributes::INVERSE));
            }
        }
    }
    #[test]
    fn colour_depth_follows_the_swift_terminal_rules() {
        let detect = |pairs: &[(&str, &str)]| {
            Depth::detect(|key| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            })
        };
        assert_eq!(
            detect(&[
                ("TERM", "xterm-256color"),
                ("NO_COLOR", "1"),
                ("COLORTERM", "truecolor")
            ]),
            Depth::None
        );
        assert_eq!(
            detect(&[("TERM", "xterm-256color"), ("NO_COLOR", "")]),
            Depth::Ansi256,
            "empty NO_COLOR is ignored"
        );
        assert_eq!(detect(&[("TERM", "xterm"), ("CLICOLOR", "0")]), Depth::None);
        assert_eq!(
            detect(&[("TERM", "xterm"), ("CLICOLOR", "0"), ("FORCE_COLOR", "1")]),
            Depth::Ansi16
        );
        assert_eq!(
            detect(&[
                ("TERM", "xterm"),
                ("CLICOLOR", "0"),
                ("FORCE_COLOR", "false")
            ]),
            Depth::None
        );
        assert_eq!(
            detect(&[("TERM", "dumb"), ("COLORTERM", "truecolor")]),
            Depth::None
        );
        assert_eq!(detect(&[("TERM", "xterm")]), Depth::Ansi16);
        assert_eq!(detect(&[]), Depth::Ansi16);
        assert_eq!(
            detect(&[("TERM", "xterm-256color")]),
            Depth::Ansi256,
            "Terminal.app-like"
        );
        assert_eq!(detect(&[("TERM", "screen-256color")]), Depth::Ansi256);
        assert_eq!(
            detect(&[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")]),
            Depth::True
        );
        assert_eq!(
            detect(&[("TERM", "xterm"), ("COLORTERM", "24bit")]),
            Depth::True
        );
        assert_eq!(detect(&[("TERM", "xterm-direct")]), Depth::True);
        assert_eq!(detect(&[("TERM", "foot-direct256")]), Depth::True);
        assert_eq!(detect(&[("TERM", "direct")]), Depth::Ansi16);
        assert_eq!(detect(&[("TERM", "xterm-directx")]), Depth::Ansi16);
    }
    #[test]
    fn every_role_stays_within_the_detected_depth_and_selection_never_needs_colour() {
        let colours = |style: Style| {
            [style.fg, style.bg]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        };
        for preset in 0..PRESETS.len() {
            for light in [false, true] {
                for depth in [Depth::None, Depth::Ansi16, Depth::Ansi256, Depth::True] {
                    let theme = Theme {
                        system: false,
                        preset,
                        light,
                        depth,
                    };
                    let roles = [
                        theme.canvas(),
                        theme.panel(),
                        theme.accent(),
                        theme.muted(),
                        theme.selected(true),
                        theme.selected(false),
                    ];
                    for colour in roles.into_iter().flat_map(colours) {
                        let allowed = match depth {
                            Depth::None => false,
                            Depth::Ansi16 => {
                                matches!(colour.intent(), opentui::style::Intent::Indexed(0..=15))
                            }
                            Depth::Ansi256 => {
                                matches!(colour.intent(), opentui::style::Intent::Indexed(_))
                            }
                            Depth::True => true,
                        };
                        assert!(allowed, "{depth:?} emitted {colour:?}");
                    }
                    if matches!(depth, Depth::None | Depth::Ansi16) {
                        assert!(theme
                            .selected(true)
                            .attributes
                            .contains(Attributes::INVERSE));
                        assert!(theme.selected(false).attributes.contains(Attributes::BOLD));
                        assert!(theme.accent().attributes.contains(Attributes::BOLD));
                    }
                    // The active row also always carries the "›" marker in lists.
                }
            }
        }
        assert_eq!(palette_index(0, 0, 0), 16);
        assert_eq!(palette_index(255, 255, 255), 231);
        assert_eq!(palette_index(14, 14, 22), 233);
        assert_eq!(palette_index(110, 86, 207), 62);
        assert_eq!(bright(110, 86, 207), Color::BRIGHT_BLUE);
        assert_eq!(bright(214, 107, 155), Color::BRIGHT_MAGENTA);
        assert_eq!(bright(201, 144, 61), Color::BRIGHT_YELLOW);
        assert_eq!(bright(56, 169, 149), Color::BRIGHT_CYAN);
        assert_eq!(bright(79, 139, 214), Color::BRIGHT_BLUE);
        assert_eq!(bright(155, 138, 251), Color::BRIGHT_BLUE);
    }
}
