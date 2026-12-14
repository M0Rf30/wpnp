//! Settings: command line over config file over defaults.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;
use wpnp_proto::types::LineType;

use crate::cli::{Global, parse_line_type};
use crate::util::warn_if_readable_by_others;

/// The keys of the TOML config file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub name: Option<String>,
    pub line_type: Option<LineSpec>,
    pub port: Option<u16>,
    pub udp_port: Option<u16>,
    pub primary: Option<String>,
    pub primary_udp: Option<u16>,
    #[serde(default)]
    pub cache: Vec<String>,
    #[serde(default)]
    pub share: Vec<PathBuf>,
    pub download_dir: Option<PathBuf>,
    /// Login of `wpnp nap`.
    #[serde(default)]
    pub nap: NapFile,
    /// Options of `wpnp nap-server`.
    #[serde(default)]
    pub nap_server: opennap::server::ServerFile,
}

/// The `[nap]` table: defaults of the `wpnp nap` login options.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NapFile {
    pub user: Option<String>,
    pub password: Option<String>,
    pub email: Option<String>,
    pub data_port: Option<u16>,
}

/// `line_type = "dsl"` or `line_type = 8`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum LineSpec {
    Number(u8),
    Name(String),
}

impl LineSpec {
    fn resolve(&self) -> Result<LineType> {
        let text = match self {
            Self::Number(n) => n.to_string(),
            Self::Name(s) => s.clone(),
        };
        parse_line_type(&text).map_err(anyhow::Error::msg)
    }
}

/// Everything the subcommands need from the global options and the config file.
#[derive(Debug)]
pub struct Settings {
    pub name: String,
    pub line_type: LineType,
    port: Option<u16>,
    udp_port: Option<u16>,
    pub primary: Option<String>,
    pub primary_udp: u16,
    pub caches: Vec<String>,
    pub share: Vec<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub quiet: bool,
    /// `--name` itself: the name of an `wpnp nap-server`. (`name` is the user name of the clients.)
    pub name_flag: Option<String>,
    pub nap: NapFile,
    pub nap_server: opennap::server::ServerFile,
    pub retry_min: Duration,
    pub retry_max: Duration,
}

impl Settings {
    pub const DEFAULT_PORT: u16 = 6699;
    pub const DEFAULT_UDP_PORT: u16 = 6257;

    /// Load the config file (the one named, or the default one when it exists) and overlay the
    /// command line.
    pub fn load(g: &Global) -> Result<Self> {
        let file = match &g.config {
            Some(path) => read_file(path)?,
            None => match default_config_path().filter(|p| p.is_file()) {
                Some(path) => read_file(&path)?,
                None => FileConfig::default(),
            },
        };
        let line_type = match (&g.line_type, &file.line_type) {
            (Some(lt), _) => *lt,
            (None, Some(spec)) => spec.resolve().context("config key `line_type`")?,
            (None, None) => LineType::Dsl,
        };
        Ok(Self {
            name: g
                .name
                .clone()
                .or(file.name)
                .unwrap_or_else(|| "wpnpuser".to_owned()),
            name_flag: g.name.clone(),
            nap: file.nap,
            nap_server: file.nap_server,
            line_type,
            port: g.port.or(file.port),
            udp_port: g.udp_port.or(file.udp_port),
            primary: g.primary.clone().or(file.primary),
            primary_udp: g
                .primary_udp
                .or(file.primary_udp)
                .unwrap_or(Self::DEFAULT_UDP_PORT),
            caches: if g.cache.is_empty() {
                file.cache
            } else {
                g.cache.clone()
            },
            share: file.share,
            download_dir: file.download_dir,
            quiet: g.quiet > 0,
            retry_min: g.retry_min.unwrap_or(Duration::from_secs(5)),
            retry_max: g.retry_max.unwrap_or(Duration::from_secs(300)),
        })
    }

    /// The TCP port for a command that listens: the given one, else `default`.
    pub fn port_or(&self, default: u16) -> u16 {
        self.port.unwrap_or(default)
    }

    /// The UDP port of a primary node.
    pub fn udp_port_or_default(&self) -> u16 {
        self.udp_port.unwrap_or(Self::DEFAULT_UDP_PORT)
    }
}

fn read_file(path: &Path) -> Result<FileConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read config file {}", path.display()))?;
    let mut file: FileConfig =
        toml::from_str(&text).with_context(|| format!("bad config file {}", path.display()))?;
    // As `ServerFile::load` does: relative paths of the server table are the file's, not the
    // current directory's. Otherwise `users = "users.db"` names another database per directory.
    if let Some(dir) = path.parent() {
        for p in [&mut file.nap_server.motd, &mut file.nap_server.users]
            .into_iter()
            .flatten()
        {
            if p.is_relative() {
                *p = dir.join(&*p);
            }
        }
    }
    let server = &file.nap_server;
    if file.nap.password.is_some() || server.link_password.is_some() || !server.admin.is_empty() {
        warn_if_readable_by_others(path);
    }
    Ok(file)
}

/// Name of the directories used before the command was called `wpnp`; read when the new ones
/// do not exist yet.
const LEGACY_DIR: &str = "mx";

/// `<base>/wpnp/<file>`, or `<base>/mx/<file>` when only the latter exists.
fn app_file(base: &Path, file: &str) -> PathBuf {
    let current = base.join("wpnp").join(file);
    if current.exists() {
        return current;
    }
    let legacy = base.join(LEGACY_DIR).join(file);
    if legacy.exists() { legacy } else { current }
}

/// `$<var>` when it is an absolute path; else, on Windows, `%<windows_var>%`; else
/// `<home>/<fallback>` with `$HOME` (`%USERPROFILE%` on Windows, where `HOME` is rarely set).
fn xdg_base(var: &str, windows_var: &str, fallback: &str) -> Option<PathBuf> {
    base_dir(
        &|name| std::env::var_os(name),
        cfg!(windows),
        var,
        windows_var,
        fallback,
    )
}

fn base_dir(
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    windows: bool,
    var: &str,
    windows_var: &str,
    fallback: &str,
) -> Option<PathBuf> {
    let absolute = |name: &str| env(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let home = |name: &str| {
        env(name)
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(fallback))
    };
    absolute(var)
        .or_else(|| windows.then(|| absolute(windows_var)).flatten())
        .or_else(|| home("HOME"))
        .or_else(|| windows.then(|| home("USERPROFILE")).flatten())
}

fn default_config_path() -> Option<PathBuf> {
    Some(app_file(
        &xdg_base("XDG_CONFIG_HOME", "APPDATA", ".config")?,
        "config.toml",
    ))
}

/// Default location of the share hash cache.
pub fn default_hash_cache() -> Option<PathBuf> {
    Some(app_file(
        &xdg_base("XDG_CACHE_HOME", "LOCALAPPDATA", ".cache")?,
        "share-hashes",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_overlays_defaults_and_cli_overlays_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wpnp.toml");
        std::fs::write(
            &path,
            "name = \"filenick\"\nline_type = \"cable\"\nport = 7000\ncache = [\"a:1\"]\nshare = [\"/srv/music\"]\ndownload_dir = \"/tmp/dl\"\n",
        )
        .unwrap();

        let g = Global {
            config: Some(path.clone()),
            ..Global::default()
        };
        let s = Settings::load(&g).unwrap();
        assert_eq!(s.name, "filenick");
        assert_eq!(s.line_type, LineType::Cable);
        assert_eq!(s.port_or(6699), 7000);
        assert_eq!(s.caches, ["a:1"]);
        assert_eq!(s.share, [PathBuf::from("/srv/music")]);

        let g = Global {
            config: Some(path),
            name: Some("clinick".into()),
            port: Some(0),
            cache: vec!["b:2".into()],
            ..Global::default()
        };
        let s = Settings::load(&g).unwrap();
        assert_eq!(s.name, "clinick");
        assert_eq!(s.port_or(6699), 0);
        assert_eq!(s.caches, ["b:2"]);
    }

    #[test]
    fn legacy_directory_is_read_only_while_the_new_one_is_absent() {
        let base = tempfile::tempdir().unwrap();
        let legacy = base.path().join("mx");
        std::fs::create_dir(&legacy).unwrap();
        std::fs::write(legacy.join("config.toml"), "").unwrap();
        assert_eq!(
            app_file(base.path(), "config.toml"),
            legacy.join("config.toml")
        );

        let current = base.path().join("wpnp");
        std::fs::create_dir(&current).unwrap();
        std::fs::write(current.join("config.toml"), "").unwrap();
        assert_eq!(
            app_file(base.path(), "config.toml"),
            current.join("config.toml")
        );
        assert_eq!(
            app_file(base.path(), "share-hashes"),
            current.join("share-hashes")
        );
    }

    #[test]
    fn base_directories_fall_back_per_platform() {
        // Absolute on every platform.
        let root = std::env::temp_dir();
        let (xdg, roaming, profile) =
            (root.join("xdg"), root.join("roaming"), root.join("profile"));
        let env = |vars: &[(&str, &Path)]| {
            let vars: Vec<(String, std::ffi::OsString)> = vars
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.as_os_str().to_owned()))
                .collect();
            move |name: &str| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        let cfg = |e: &dyn Fn(&str) -> Option<std::ffi::OsString>, windows| {
            base_dir(e, windows, "XDG_CONFIG_HOME", "APPDATA", ".config")
        };
        assert_eq!(
            cfg(&env(&[("HOME", &profile)]), false),
            Some(profile.join(".config"))
        );
        assert_eq!(
            cfg(
                &env(&[("XDG_CONFIG_HOME", &xdg), ("HOME", &profile)]),
                false
            ),
            Some(xdg)
        );
        // A relative XDG value is ignored.
        assert_eq!(
            cfg(
                &env(&[("XDG_CONFIG_HOME", Path::new("rel")), ("HOME", &profile)]),
                false
            ),
            Some(profile.join(".config"))
        );
        // Windows has no HOME: the roaming profile, else the user profile.
        assert_eq!(
            cfg(
                &env(&[("APPDATA", &roaming), ("USERPROFILE", &profile)]),
                true
            ),
            Some(roaming)
        );
        assert_eq!(
            cfg(&env(&[("USERPROFILE", &profile)]), true),
            Some(profile.join(".config"))
        );
        assert_eq!(cfg(&env(&[]), true), None);
        // `USERPROFILE` is a Windows thing only.
        assert_eq!(cfg(&env(&[("USERPROFILE", &profile)]), false), None);
    }

    #[test]
    fn server_paths_are_relative_to_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wpnp.toml");
        let absolute = std::env::temp_dir().join("motd.txt");
        std::fs::write(
            &path,
            format!(
                "[nap_server]\nusers = \"users.db\"\nmotd = {:?}\n",
                absolute.display().to_string()
            ),
        )
        .unwrap();
        let file = read_file(&path).unwrap();
        assert_eq!(file.nap_server.users, Some(dir.path().join("users.db")));
        assert_eq!(file.nap_server.motd, Some(absolute));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wpnp.toml");
        std::fs::write(&path, "nmae = \"typo\"\n").unwrap();
        let g = Global {
            config: Some(path),
            ..Global::default()
        };
        assert!(Settings::load(&g).is_err());
    }
}
