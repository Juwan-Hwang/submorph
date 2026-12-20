//! Rule-set URL mapping between mihomo (`.mrs`/`.yaml`/`.list`) and sing-box
//! (`.srs`) builds of the same public lists, and geo database lookups.
//!
//! Only well-known public repositories are mapped: MetaCubeX/meta-rules-dat
//! (branches `meta` and `sing`), SagerNet/sing-geosite and SagerNet/sing-geoip
//! (branch `rule-set`). Anything else is reported rather than guessed.

/// The geo database a rule list was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Geo {
    Site,
    Ip,
}

/// The geo category a public rule-list URL is a build of: a
/// MetaCubeX/meta-rules-dat `geo` / `geo-lite` list (any branch, any format)
/// or a SagerNet sing-geosite / sing-geoip rule set. Clients with geosite and
/// geoip databases (Xray) can match the category directly instead of
/// fetching the list.
pub fn geo_category(url: &str) -> Option<(Geo, String)> {
    let path = url.split(['?', '#']).next()?;
    let (dir, file) = path.rsplit_once('/')?;
    let (stem, ext) = file.rsplit_once('.')?;
    if !matches!(
        ext,
        "mrs" | "srs" | "yaml" | "yml" | "list" | "txt" | "json"
    ) || stem.is_empty()
    {
        return None;
    }
    if path.contains("meta-rules-dat") && (dir.contains("/geo/") || dir.contains("/geo-lite/")) {
        return match dir.rsplit('/').next()? {
            "geosite" => Some((Geo::Site, stem.to_ascii_lowercase())),
            "geoip" => Some((Geo::Ip, stem.to_ascii_lowercase())),
            _ => None,
        };
    }
    if ext == "srs" {
        if path.contains("sing-geosite")
            && let Some(n) = stem.strip_prefix("geosite-")
        {
            return Some((Geo::Site, n.to_ascii_lowercase()));
        }
        if path.contains("sing-geoip")
            && let Some(n) = stem.strip_prefix("geoip-")
        {
            return Some((Geo::Ip, n.to_ascii_lowercase()));
        }
    }
    None
}

/// sing-box rule-set URL for `GEOSITE,<name>`.
pub fn geosite_srs(name: &str) -> String {
    format!(
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{}.srs",
        name.to_ascii_lowercase()
    )
}

/// sing-box rule-set URL for `GEOIP,<code>`.
pub fn geoip_srs(code: &str) -> String {
    format!(
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{}.srs",
        code.to_ascii_lowercase()
    )
}

/// Maps a mihomo rule-provider URL from meta-rules-dat to the sing-box build.
pub fn mihomo_to_srs(url: &str) -> Option<String> {
    if !url.contains("meta-rules-dat") {
        return None;
    }
    let (stem, ext) = url.rsplit_once('.')?;
    if !matches!(ext, "mrs" | "yaml" | "yml" | "list" | "txt") {
        return None;
    }
    if !(stem.contains("/geo/") || stem.contains("/geo-lite/")) {
        return None;
    }
    let swapped = if stem.contains("/meta/geo") {
        stem.replacen("/meta/geo", "/sing/geo", 1)
    } else if stem.contains("@meta/") {
        stem.replacen("@meta/", "@sing/", 1)
    } else if stem.contains("/refs/heads/meta/") {
        stem.replacen("/refs/heads/meta/", "/refs/heads/sing/", 1)
    } else if stem.contains("/release/") {
        stem.replacen("/release/", "/sing/", 1)
    } else {
        return None;
    };
    Some(format!("{swapped}.srs"))
}

/// Maps a sing-box `.srs` URL back to the mihomo `.mrs` build of the same list.
pub fn srs_to_mrs(url: &str) -> Option<String> {
    let stem = url.strip_suffix(".srs")?;
    if stem.contains("meta-rules-dat") {
        let swapped = if stem.contains("/sing/geo") {
            stem.replacen("/sing/geo", "/meta/geo", 1)
        } else if stem.contains("@sing/") {
            stem.replacen("@sing/", "@meta/", 1)
        } else {
            return None;
        };
        return Some(format!("{swapped}.mrs"));
    }
    if let Some(name) = stem.rsplit('/').next() {
        if stem.contains("sing-geosite")
            && let Some(n) = name.strip_prefix("geosite-")
        {
            return Some(format!(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{n}.mrs"
            ));
        }
        if stem.contains("sing-geoip")
            && let Some(n) = name.strip_prefix("geoip-")
        {
            return Some(format!(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{n}.mrs"
            ));
        }
    }
    None
}

/// blackmatrix7/ios_rule_script list name for a v2fly/MetaCubeX geosite
/// service category. The lists are curated separately, so this is an
/// approximation of the geosite data.
pub fn geosite_blackmatrix7(name: &str) -> Option<&'static str> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "openai" => "OpenAI",
        "google" => "Google",
        "youtube" => "YouTube",
        "telegram" => "Telegram",
        "netflix" => "Netflix",
        "github" => "GitHub",
        "microsoft" => "Microsoft",
        "apple" => "Apple",
        "twitter" | "x" => "Twitter",
        "facebook" => "Facebook",
        "instagram" => "Instagram",
        "spotify" => "Spotify",
        "disney" => "Disney",
        "bilibili" => "BiliBili",
        "tiktok" => "TikTok",
        "amazon" => "Amazon",
        "cloudflare" => "Cloudflare",
        "steam" => "Steam",
        "paypal" => "PayPal",
        "whatsapp" => "Whatsapp",
        "discord" => "Discord",
        "bing" => "Bing",
        "onedrive" => "OneDrive",
        "anthropic" | "claude" => "Claude",
        "google-gemini" | "gemini" => "Gemini",
        "twitch" => "Twitch",
        "reddit" => "Reddit",
        "primevideo" => "PrimeVideo",
        "hbo" => "HBO",
        "hulu" => "Hulu",
        "docker" => "Docker",
        "notion" => "Notion",
        "line" => "Line",
        "pixiv" => "Pixiv",
        "epicgames" => "Epic",
        "nintendo" => "Nintendo",
        "sony" => "Sony",
        "playstation" => "PlayStation",
        "xbox" => "Xbox",
        "tencent" => "Tencent",
        "alibaba" => "Alibaba",
        "bytedance" => "ByteDance",
        "baidu" => "Baidu",
        "bahamut" => "Bahamut",
        "dropbox" => "Dropbox",
        "speedtest" | "ookla-speedtest" => "Speedtest",
        _ => return None,
    })
}

/// Like [`geosite_blackmatrix7`], plus the broad categories blackmatrix7
/// also publishes (China, Global, Advertising, Lan).
pub fn geosite_blackmatrix7_broad(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "cn" | "geolocation-cn" | "china-list" => Some("China"),
        "geolocation-!cn" => Some("Global"),
        "category-ads-all" => Some("Advertising"),
        "private" => Some("Lan"),
        n => geosite_blackmatrix7(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_meta_rules_dat() {
        assert_eq!(
            mihomo_to_srs("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.mrs").as_deref(),
            Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/openai.srs")
        );
        assert_eq!(
            mihomo_to_srs(
                "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
            )
            .as_deref(),
            Some("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/cn.srs")
        );
        assert_eq!(mihomo_to_srs("https://example.com/my.yaml"), None);
        assert_eq!(
            geo_category(
                "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
            ),
            Some((Geo::Ip, "cn".into()))
        );
        assert_eq!(
            geo_category(
                "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo-lite/geosite/geolocation-!cn.yaml?raw=1"
            ),
            Some((Geo::Site, "geolocation-!cn".into()))
        );
        assert_eq!(
            geo_category(&geosite_srs("OpenAI")),
            Some((Geo::Site, "openai".into()))
        );
        assert_eq!(
            geo_category("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/x.yaml").map(|g| g.0),
            None
        );
        assert_eq!(geo_category("https://example.com/geosite/cn.mrs"), None);
        assert_eq!(
            srs_to_mrs(&geosite_srs("cn")).as_deref(),
            Some(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
            )
        );
    }
}
