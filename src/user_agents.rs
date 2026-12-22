//! The User-Agents subscription clients send, so a subscription can be
//! fetched as each client fetches it. Providers often choose the format by
//! User-Agent (mihomo YAML for one, sing-box JSON for another), and fetching
//! one URL as several clients is how [`crate::model::Variants`] gets each format's
//! form of the same nodes.
//!
//! Every string is byte for byte what the client sends, read from the source
//! of its latest release as of 2026-12-22 (the tag and file are in
//! [`Client::source`]). A part the client fills in at run time is fixed here
//! and named in the id: the platform (`-android`, `-windows`...) and, for the
//! sing-box apps, the language, as an English (United States) device sends
//! it (`en_US`). Update a string only from the client's own source.
//!
//! Not listed, because no published source gives their exact string: Stash,
//! Surge, Shadowrocket, Quantumult X, Loon and Egern are closed source and
//! their documentation does not state the User-Agent they send; Karing's
//! published source (v1.2.28.3100) leaves out the code that builds its
//! User-Agent (`lib/app/utils/http_utils.dart`); Xray-core fetches no
//! subscriptions (its clients, v2rayN and v2rayNG, are listed). For these,
//! pass the string you see the client send with `--user-agent`.

/// A subscription client and the User-Agent it sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Client {
    /// The name `--client` and `client=` take.
    pub id: &'static str,
    /// The client as its authors name it.
    pub name: &'static str,
    /// The exact header value.
    pub user_agent: &'static str,
    /// The release and source file the value was read from.
    pub source: &'static str,
}

const MIHOMO_SRC: &str = "MetaCubeX/mihomo v1.19.35 (af0c8cd): config/config.go:506 \
`\"clash.meta/\" + C.Version`; release builds set C.Version to the tag \
(.github/workflows/build.yml:190-198, Makefile:15)";
const FLCLASH_SRC: &str = "chen08209/FlClash v0.9.7 (d488ab6): lib/common/package.dart:8-12 \
(`FlClash/v$version clash-verge Platform/${Platform.operatingSystem}`), \
lib/common/constant.dart:16, pubspec.yaml:4; sent by lib/common/request.dart:47-53";
const SFA_SRC: &str = "SagerNet/sing-box v1.14.10 (b668747), clients/android = \
sing-box-for-android dccb1e2: app/src/main/java/io/nekohasekai/sfa/utils/HTTPClient.kt:10-16; \
Libbox.version() is C.Version (experimental/libbox/setup.go:131)";
const SF_APPLE_SRC: &str = "SagerNet/sing-box v1.14.10 (b668747), clients/apple = \
sing-box-for-apple be83252: Library/Network/HTTPClient.swift:5-12, \
Library/Shared/Variant.swift:12-16 (SFI iOS, SFM macOS, SFT tvOS)";
const HIDDIFY_SRC: &str = "hiddify/hiddify-app v5.9.15 (365a2f5): \
lib/core/model/app_info_entity.dart:20, lib/core/app_info/app_info_provider.dart:26 \
(Platform.operatingSystem), pubspec.yaml:4";

/// Every client with a User-Agent taken from its source. The first is
/// the one in `fetch::DEFAULT_USER_AGENT`.
pub const CLIENTS: &[Client] = &[
    Client {
        id: "mihomo",
        name: "mihomo (Clash.Meta)",
        user_agent: "clash.meta/v1.19.35",
        source: MIHOMO_SRC,
    },
    Client {
        id: "clash-verge",
        name: "Clash Verge Rev",
        user_agent: "clash-verge/v2.6.0",
        source: "clash-verge-rev/clash-verge-rev v2.6.0 (a5f58a7): \
src-tauri/src/utils/network.rs:274-281 (`clash-verge/v{CARGO_PKG_VERSION}`), \
src-tauri/Cargo.toml:3",
    },
    Client {
        id: "flclash-android",
        name: "FlClash (Android)",
        user_agent: "FlClash/v0.9.7 clash-verge Platform/android",
        source: FLCLASH_SRC,
    },
    Client {
        id: "flclash-windows",
        name: "FlClash (Windows)",
        user_agent: "FlClash/v0.9.7 clash-verge Platform/windows",
        source: FLCLASH_SRC,
    },
    Client {
        id: "flclash-macos",
        name: "FlClash (macOS)",
        user_agent: "FlClash/v0.9.7 clash-verge Platform/macos",
        source: FLCLASH_SRC,
    },
    Client {
        id: "flclash-linux",
        name: "FlClash (Linux)",
        user_agent: "FlClash/v0.9.7 clash-verge Platform/linux",
        source: FLCLASH_SRC,
    },
    Client {
        id: "sfa",
        name: "sing-box for Android (SFA), English (US)",
        user_agent: "SFA (sing-box 1.14.10; language en_US)",
        source: SFA_SRC,
    },
    Client {
        id: "sfi",
        name: "sing-box for iOS (SFI), English (US)",
        user_agent: "SFI (sing-box 1.14.10; language en_US)",
        source: SF_APPLE_SRC,
    },
    Client {
        id: "sfm",
        name: "sing-box for macOS (SFM), English (US)",
        user_agent: "SFM (sing-box 1.14.10; language en_US)",
        source: SF_APPLE_SRC,
    },
    Client {
        id: "sft",
        name: "sing-box for Apple tvOS (SFT), English (US)",
        user_agent: "SFT (sing-box 1.14.10; language en_US)",
        source: SF_APPLE_SRC,
    },
    Client {
        id: "hiddify-android",
        name: "Hiddify (Android)",
        user_agent: "HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box",
        source: HIDDIFY_SRC,
    },
    Client {
        id: "hiddify-ios",
        name: "Hiddify (iOS)",
        user_agent: "HiddifyNext/5.9.15 (ios) like ClashMeta v2ray sing-box",
        source: HIDDIFY_SRC,
    },
    Client {
        id: "hiddify-windows",
        name: "Hiddify (Windows)",
        user_agent: "HiddifyNext/5.9.15 (windows) like ClashMeta v2ray sing-box",
        source: HIDDIFY_SRC,
    },
    Client {
        id: "hiddify-macos",
        name: "Hiddify (macOS)",
        user_agent: "HiddifyNext/5.9.15 (macos) like ClashMeta v2ray sing-box",
        source: HIDDIFY_SRC,
    },
    Client {
        id: "hiddify-linux",
        name: "Hiddify (Linux)",
        user_agent: "HiddifyNext/5.9.15 (linux) like ClashMeta v2ray sing-box",
        source: HIDDIFY_SRC,
    },
    Client {
        id: "v2rayn",
        name: "v2rayN",
        user_agent: "v2rayN/7.25.6",
        source: "2dust/v2rayN 7.25.6 (1883178): v2rayN/ServiceLib/Common/Utils.cs:925-952 \
(GetVersion(false), `{AppName}/{Version.ToString(3)}`), \
v2rayN/ServiceLib/Services/DownloadService.cs:277-281, v2rayN/Directory.Build.props:4",
    },
    Client {
        id: "v2rayng",
        name: "v2rayNG",
        user_agent: "v2rayNG/2.3.15",
        source: "2dust/v2rayNG 2.3.15 (57907cf): \
V2rayNG/app/src/main/java/com/v2ray/ang/util/HttpUtil.kt:159-160 \
(`v2rayNG/${BuildConfig.VERSION_NAME}`), V2rayNG/app/build.gradle.kts:17",
    },
];

/// The client named `id` (case-insensitive).
pub fn client(id: &str) -> Option<&'static Client> {
    CLIENTS.iter().find(|c| c.id.eq_ignore_ascii_case(id))
}

/// The client ids, comma-separated, for help and error messages.
pub fn ids() -> String {
    CLIENTS.iter().map(|c| c.id).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_strings_are_valid_header_values() {
        for (i, c) in CLIENTS.iter().enumerate() {
            assert!(CLIENTS[..i].iter().all(|o| o.id != c.id), "{}", c.id);
            assert!(
                c.user_agent
                    .bytes()
                    .all(|b| b == b' ' || b.is_ascii_graphic()),
                "{}",
                c.id
            );
        }
        assert_eq!(
            client("SFA").unwrap().user_agent,
            "SFA (sing-box 1.14.10; language en_US)"
        );
        assert!(client("stash").is_none());
    }
}
