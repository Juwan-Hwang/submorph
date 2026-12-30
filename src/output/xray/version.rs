//! The Xray-core release a config is written for.
//!
//! Xray-core names releases by date (`v26.12.22`) and may change its config
//! format in any of them, so a release line is the release that changed what
//! submorph writes, standing for every release up to the next line.

use std::fmt;
use std::str::FromStr;

/// An Xray-core release line.
///
/// The default is the oldest one, [`XrayVersion::V26_11_9`], as for
/// [`crate::SingBoxVersion`] and [`crate::MihomoVersion`]: everything it
/// writes still loads in the newer releases, which only warn about
/// deprecated settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum XrayVersion {
    /// v26.11.9: the config loader the Xray target was written against.
    #[default]
    V26_11_9,
    /// v26.12.22: the `blackhole` outbound is deprecated in favour of
    /// `freedom` with a blocking `firewall` rule (infra/conf/blackhole.go:23).
    V26_12_22,
}

impl XrayVersion {
    /// Every release line, oldest first.
    pub const ALL: [XrayVersion; 2] = [Self::V26_11_9, Self::V26_12_22];
    /// The newest release line submorph writes for.
    pub const LATEST: XrayVersion = Self::V26_12_22;

    /// `26.11.9`, `26.12.22`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V26_11_9 => "26.11.9",
            Self::V26_12_22 => "26.12.22",
        }
    }

    fn date(self) -> [u32; 3] {
        match self {
            Self::V26_11_9 => [26, 11, 9],
            Self::V26_12_22 => [26, 12, 22],
        }
    }
}

impl fmt::Display for XrayVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for XrayVersion {
    type Err = String;

    /// Reads `26.12.22` or `v26.12.22`; a release between two lines takes
    /// the older one, and one after the newest line takes that line.
    fn from_str(s: &str) -> Result<Self, String> {
        let choices = || {
            Self::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let Some(date) = super::super::release_numbers::<3>(s) else {
            return Err(format!(
                "invalid Xray version {s:?} (expected one of {})",
                choices()
            ));
        };
        Self::ALL
            .into_iter()
            .rev()
            .find(|v| v.date() <= date)
            .ok_or_else(|| {
                format!(
                    "Xray {} is not supported: submorph writes the {} format, which older releases may not load (expected one of {})",
                    date.map(|n| n.to_string()).join("."),
                    Self::ALL[0],
                    choices()
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::XrayVersion as V;

    #[test]
    fn parses_releases_into_lines() {
        for (s, v) in [
            ("26.11.9", V::V26_11_9),
            ("v26.11.30", V::V26_11_9),
            ("26.12.22", V::V26_12_22),
            (" v26.12.22 ", V::V26_12_22),
            ("27.1.5", V::V26_12_22),
        ] {
            assert_eq!(s.parse::<V>(), Ok(v), "{s}");
        }
        assert_eq!(V::default(), V::V26_11_9);
        assert_eq!(V::LATEST, *V::ALL.last().unwrap());
        for v in V::ALL {
            assert_eq!(v.to_string().parse::<V>(), Ok(v));
        }
    }

    #[test]
    fn rejects_old_and_malformed_versions() {
        let e = "26.10.31".parse::<V>().unwrap_err();
        assert!(e.contains("writes the 26.11.9 format"), "{e}");
        for s in ["", "26.12", "26.12.22.1", "latest", "v26.x.1"] {
            let e = s.parse::<V>().unwrap_err();
            assert!(e.starts_with("invalid Xray version"), "{s}: {e}");
        }
    }
}
