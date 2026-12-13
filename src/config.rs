use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Config {
    pub global: Option<Global>,
    pub interfaces: BTreeMap<String, Option<InterfaceConfig>>,
}

#[derive(Deserialize)]
pub struct Global {
    pub log_level: Option<i64>,
    pub stale_client_sweep_interval_seconds: Option<u64>,
}

#[derive(Default, Deserialize)]
pub struct InterfaceConfig {
    pub ifname: Option<String>,
    pub master: Option<bool>,
    pub arpproxy_routing: Option<bool>,
}

pub fn read(path: &Path) -> Result<Config> {
    let bytes = fs::read(path).with_context(|| format!("read config {}", path.display()))?;
    let config: Config = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse config {}", path.display()))?;
    if let Some(seconds) = config
        .global
        .as_ref()
        .and_then(|global| global.stale_client_sweep_interval_seconds)
    {
        ensure!(
            (1..=9_223_372_036).contains(&seconds),
            "stale_client_sweep_interval_seconds is out of range"
        );
    }
    Ok(config)
}

pub fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < nix::libc::IFNAMSIZ
        && name != "."
        && name != ".."
        && !name.contains(['/', ':', '\0'])
        && !name.chars().any(char::is_whitespace)
}
