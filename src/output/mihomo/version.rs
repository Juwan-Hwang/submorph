//! The mihomo release a config is written for.
//!
//! mihomo rejects a whole config when one proxy has a type it does not know
//! (`adapter/parser.go` ends its `switch proxyType` with
//! `unsupport proxy type`), so a proxy type added in a later release is
//! written only when the caller says the client runs that release or a newer
//! one. mihomo adds types in patch releases, so its release lines are full
//! versions: a version names the newest line at or below it.

use std::fmt;
use std::str::FromStr;

/// A mihomo release line: the release that changed what submorph may write,
/// standing for every release up to the next line.
///
/// The default is the oldest one, [`MihomoVersion::V1_19_34`], for the same
/// reason as [`crate::SingBoxVersion`]'s: a client on a newer core only
/// misses the proxy types that need it, each reported, while a config with
/// them makes an older core reject the whole file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum MihomoVersion {
    /// 1.19.34 and later releases before 1.19.36: the oldest release the
    /// mihomo output is checked against.
    #[default]
    V1_19_34,
    /// 1.19.36: adds the NaiveProxy proxy and listener and Sudoku v2
    /// (`server-key`).
    V1_19_36,
}

impl MihomoVersion {
    /// Every release line, oldest first.
    pub const ALL: [MihomoVersion; 2] = [Self::V1_19_34, Self::V1_19_36];
    /// The newest release line submorph writes for.
    pub const LATEST: MihomoVersion = Self::V1_19_36;

    /// `1.19.34`, `1.19.36`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_19_34 => "1.19.34",
            Self::V1_19_36 => "1.19.36",
        }
    }

    fn patch(self) -> u32 {
        match self {
            Self::V1_19_34 => 34,
            Self::V1_19_36 => 36,
        }
    }
}

impl fmt::Display for MihomoVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MihomoVersion {
    type Err = String;

    /// Reads `1.19.36`, `v1.19.36` or `1.19.37-rc1`; a release between two
    /// lines takes the older one (`1.19.35` is 1.19.34).
    fn from_str(s: &str) -> Result<Self, String> {
        let choices = || {
            Self::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let Some([major, minor, patch]) = super::super::release_numbers::<3>(s) else {
            return Err(format!(
                "invalid mihomo version {s:?} (expected one of {})",
                choices()
            ));
        };
        let oldest = Self::ALL[0];
        if (major, minor) == (1, 19) {
            if let Some(v) = Self::ALL.into_iter().rev().find(|v| v.patch() <= patch) {
                return Ok(v);
            }
        }
        Err(if (major, minor) <= (1, 19) {
            format!(
                "mihomo {major}.{minor}.{patch} is not supported: submorph's mihomo output is checked against {oldest} and later (expected one of {})",
                choices()
            )
        } else {
            format!(
                "mihomo {major}.{minor}.{patch} is newer than submorph knows (expected one of {}; {} output loads in newer releases that keep its format)",
                choices(),
                Self::LATEST
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::MihomoVersion as V;

    #[test]
    fn parses_releases_into_lines() {
        for (s, v) in [
            ("1.19.34", V::V1_19_34),
            ("v1.19.35", V::V1_19_34),
            (" 1.19.36 ", V::V1_19_36),
            ("v1.19.36", V::V1_19_36),
            ("1.19.40-rc1", V::V1_19_36),
        ] {
            assert_eq!(s.parse::<V>(), Ok(v), "{s}");
        }
        assert_eq!(V::default(), V::V1_19_34);
        assert_eq!(V::LATEST, *V::ALL.last().unwrap());
        for v in V::ALL {
            assert_eq!(v.to_string().parse::<V>(), Ok(v));
        }
    }

    #[test]
    fn rejects_unknown_and_malformed_versions() {
        let e = "1.19.20".parse::<V>().unwrap_err();
        assert!(e.contains("checked against 1.19.34 and later"), "{e}");
        let e = "1.18.10".parse::<V>().unwrap_err();
        assert!(e.contains("not supported"), "{e}");
        let e = "1.20.0".parse::<V>().unwrap_err();
        assert!(e.contains("newer than submorph knows"), "{e}");
        assert!(e.contains("1.19.36 output loads"), "{e}");
        for s in ["", "1.19", "alpha-148bb6b", "1.19.x", "1.19.36.1", "latest"] {
            let e = s.parse::<V>().unwrap_err();
            assert!(e.starts_with("invalid mihomo version"), "{s}: {e}");
        }
    }
}
