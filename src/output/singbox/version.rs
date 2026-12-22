//! The sing-box release a config is written for.
//!
//! sing-box rejects a whole config when one outbound has a type it does not
//! know, so a node type added in a later release is written only when the
//! caller says the client runs that release or a newer one. Everything else
//! submorph writes is the 1.12 format, which every release since loads.

use std::fmt;
use std::str::FromStr;

/// A sing-box release line (major.minor; patch releases share a format).
///
/// The default is the oldest one, [`SingBoxVersion::V1_12`], so the output
/// loads in every sing-box submorph supports: a client on a newer core only
/// misses the node types that need it, each reported, while a config with
/// them makes an older core reject the whole file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum SingBoxVersion {
    /// 1.12: typed DNS servers, rule actions, `domain_resolver`.
    #[default]
    V1_12,
    /// 1.13: adds the NaiveProxy outbound.
    V1_13,
    /// 1.14: adds the Snell outbound.
    V1_14,
}

impl SingBoxVersion {
    /// Every release line, oldest first.
    pub const ALL: [SingBoxVersion; 3] = [Self::V1_12, Self::V1_13, Self::V1_14];
    /// The newest release line submorph writes for.
    pub const LATEST: SingBoxVersion = Self::V1_14;

    /// `1.12`, `1.13`, `1.14`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_12 => "1.12",
            Self::V1_13 => "1.13",
            Self::V1_14 => "1.14",
        }
    }

    fn minor(self) -> u32 {
        match self {
            Self::V1_12 => 12,
            Self::V1_13 => 13,
            Self::V1_14 => 14,
        }
    }
}

impl fmt::Display for SingBoxVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SingBoxVersion {
    type Err = String;

    /// Reads `1.14`, `1.14.10`, `v1.14.10` or `1.14.0-beta.1`: only the
    /// release line counts.
    fn from_str(s: &str) -> Result<Self, String> {
        let choices = || {
            Self::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let t = s.trim();
        let t = t.strip_prefix(['v', 'V']).unwrap_or(t);
        let t = t.split_once('-').map_or(t, |(v, _)| v);
        let mut parts = t.split('.');
        let num = |p: Option<&str>| {
            p.filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse::<u32>().ok())
        };
        let (major, minor, patch) = (num(parts.next()), num(parts.next()), parts.next());
        let well_formed = patch.is_none_or(|p| num(Some(p)).is_some()) && parts.next().is_none();
        let (Some(1), Some(minor), true) = (major, minor, well_formed) else {
            return Err(format!(
                "invalid sing-box version {s:?} (expected one of {})",
                choices()
            ));
        };
        if let Some(v) = Self::ALL.into_iter().find(|v| v.minor() == minor) {
            return Ok(v);
        }
        Err(if minor < Self::V1_12.minor() {
            format!(
                "sing-box 1.{minor} is not supported: submorph writes the 1.12 format, which older releases cannot load (expected one of {})",
                choices()
            )
        } else {
            format!(
                "sing-box 1.{minor} is newer than submorph knows (expected one of {}; {} output loads in newer pre-releases too)",
                choices(),
                Self::LATEST
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::SingBoxVersion as V;

    #[test]
    fn parses_release_lines_and_full_versions() {
        for (s, v) in [
            ("1.12", V::V1_12),
            ("1.12.0", V::V1_12),
            (" v1.13.11 ", V::V1_13),
            ("1.14", V::V1_14),
            ("1.14.10", V::V1_14),
            ("1.14.0-beta.1", V::V1_14),
        ] {
            assert_eq!(s.parse::<V>(), Ok(v), "{s}");
        }
        assert_eq!(V::default(), V::V1_12);
        assert_eq!(V::LATEST, *V::ALL.last().unwrap());
        assert!(V::V1_12 < V::V1_13 && V::V1_13 < V::V1_14);
        for v in V::ALL {
            assert_eq!(v.to_string().parse::<V>(), Ok(v));
        }
    }

    #[test]
    fn rejects_unknown_and_malformed_versions() {
        let e = "1.11".parse::<V>().unwrap_err();
        assert!(e.contains("1.12 format"), "{e}");
        let e = "1.15.0-beta.4".parse::<V>().unwrap_err();
        assert!(e.contains("newer than submorph knows"), "{e}");
        assert!(e.contains("1.14 output loads"), "{e}");
        for s in [
            "", "1", "2.0", "1.x", "1.14.", "1.14.1.2", "latest", "1..14",
        ] {
            let e = s.parse::<V>().unwrap_err();
            assert!(e.starts_with("invalid sing-box version"), "{s}: {e}");
        }
    }
}
