//! Operator-supplied RTT bands for a single verifier endpoint.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

pub(crate) const PROFILE_PATH: &str = "geoip/rtt-profile.json";
pub(crate) const CITY_DB_PATH: &str = "geoip/GeoLite2-City.mmdb";

static PROFILE: OnceLock<Profile> = OnceLock::new();

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Country,
    Region,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Band {
    min_ms: u16,
    max_ms: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u32,
    scope: Scope,
    bands: BTreeMap<String, Band>,
}

impl Profile {
    fn parse(json: &str) -> Result<Self> {
        let profile: Self = serde_json::from_str(json).context("invalid RTT profile JSON")?;
        ensure!(profile.version == 1, "unsupported RTT profile version");
        ensure!(!profile.bands.is_empty(), "RTT profile has no bands");

        for (key, band) in &profile.bands {
            let (country, region) = match profile.scope {
                Scope::Country => (key.as_str(), None),
                Scope::Region => {
                    let (country, region) = key
                        .split_once('-')
                        .with_context(|| format!("invalid regional band key {key:?}"))?;
                    (country, Some(region))
                }
            };
            ensure!(
                country.len() == 2
                    && country.bytes().all(|b| b.is_ascii_uppercase())
                    && region.is_none_or(|code| {
                        (1..=3).contains(&code.len())
                            && code
                                .bytes()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    }),
                "invalid RTT band key {key:?}"
            );
            ensure!(band.min_ms < band.max_ms, "invalid RTT bounds for {key}");
        }
        Ok(profile)
    }

    fn bounds(&self, key: &str) -> Option<(u16, u16)> {
        self.bands.get(key).map(|band| (band.min_ms, band.max_ms))
    }
}

pub(crate) fn load() -> Result<()> {
    let json = std::fs::read_to_string(PROFILE_PATH)
        .with_context(|| format!("read RTT profile {PROFILE_PATH}"))?;
    let profile = Profile::parse(&json).with_context(|| format!("load {PROFILE_PATH}"))?;
    ensure!(PROFILE.set(profile).is_ok(), "RTT profile already loaded");
    Ok(())
}

pub(crate) fn regional() -> bool {
    PROFILE.get().is_some_and(|p| p.scope == Scope::Region)
}

pub(crate) fn bounds(key: &str) -> Option<(u16, u16)> {
    PROFILE.get()?.bounds(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_profiles_load_and_skip_unmeasured_geo() {
        let country = Profile::parse(include_str!("../deploy/rtt-country.example.json")).unwrap();
        let region = Profile::parse(include_str!("../deploy/rtt-region.example.json")).unwrap();
        assert_eq!(country.bounds("DE"), Some((0, 85)));
        assert_eq!(country.bounds("DE-HE"), None);
        assert_eq!(region.bounds("DE-HE"), Some((0, 65)));
        assert_eq!(region.bounds("DE"), None);
        assert_eq!(region.bounds("DE-BE"), None);
    }

    #[test]
    fn rejects_bad_keys_and_bounds() {
        for (scope, key, min, max) in [
            ("country", "DE-HE", 0, 10),
            ("country", "de", 0, 10),
            ("region", "DE", 0, 10),
            ("region", "DE-HE-X", 0, 10),
            ("region", "DE-HE", 10, 10),
            ("region", "DE-HE", 10, 0),
        ] {
            let json = serde_json::json!({
                "version": 1,
                "scope": scope,
                "bands": { (key): { "min_ms": min, "max_ms": max } }
            });
            assert!(Profile::parse(&json.to_string()).is_err(), "{json}");
        }
    }
}
