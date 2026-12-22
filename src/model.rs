//! The intermediate representation (IR).
//!
//! Every input parses into a [`Config`]; every output renders from one.
//! Typed fields cover what the outputs understand. Anything else is kept in
//! the `extra` maps so that a same-format round trip loses nothing, and new
//! outputs can read fields the IR does not model yet.
//!
//! The types are plain data: build them with struct literals (most have a
//! [`Default`]) and change their public fields freely. The enums are
//! `#[non_exhaustive]`, since new protocols, transports and rule types are
//! added as clients gain them; match them with a wildcard arm. A field added
//! to a struct or to an enum variant is a breaking change and comes with a
//! minor version bump while submorph is 0.x.

use crate::value::{Map, Value};

/// The format a config was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SourceFormat {
    #[default]
    /// Clash/Mihomo YAML.
    ClashYaml,
    /// Clash/Mihomo config written as JSON.
    ClashJson,
    /// sing-box JSON.
    SingBox,
    /// Share links (`vmess://`, `trojan://`...), plain or Base64.
    Links,
    /// Quantumult X config or server list.
    QuantumultX,
    /// Surge (or Surfboard) profile.
    Surge,
    /// Loon config.
    Loon,
}

impl SourceFormat {
    /// Every format, in the order [`SourceFormat::id`] names are listed.
    pub const ALL: [SourceFormat; 7] = [
        SourceFormat::ClashYaml,
        SourceFormat::ClashJson,
        SourceFormat::SingBox,
        SourceFormat::Links,
        SourceFormat::QuantumultX,
        SourceFormat::Surge,
        SourceFormat::Loon,
    ];

    /// The format a node variant is filed under: Clash YAML and JSON are one
    /// format written two ways, so they share it.
    pub fn family(self) -> SourceFormat {
        match self {
            SourceFormat::ClashJson => SourceFormat::ClashYaml,
            other => other,
        }
    }

    /// The name of the format's family in `x-variants` and `x-origin`.
    pub fn id(self) -> &'static str {
        match self.family() {
            SourceFormat::ClashYaml | SourceFormat::ClashJson => "clash",
            SourceFormat::SingBox => "sing-box",
            SourceFormat::Links => "links",
            SourceFormat::QuantumultX => "quantumultx",
            SourceFormat::Surge => "surge",
            SourceFormat::Loon => "loon",
        }
    }

    /// The family named `id` (see [`SourceFormat::id`]).
    pub fn from_id(id: &str) -> Option<SourceFormat> {
        SourceFormat::ALL
            .into_iter()
            .find(|f| f.id() == id)
            .map(SourceFormat::family)
    }
}

/// A whole client configuration.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// The format the config was read from.
    pub source: SourceFormat,
    /// Outbound nodes, in source order.
    pub proxies: Vec<Proxy>,
    /// Proxy groups, in source order.
    pub groups: Vec<Group>,
    /// Routing rules, in order; the first match wins.
    pub rules: Vec<Rule>,
    /// Rule providers (rule sets) that rules refer to.
    pub rule_providers: Vec<RuleProvider>,
    /// Proxy providers are remote node lists; they are kept for mihomo and
    /// reported for targets that cannot fetch them.
    pub proxy_providers: Vec<(String, Value)>,
    /// DNS settings, when the source has any.
    pub dns: Option<Dns>,
    /// Ports, mode and controller settings.
    pub general: General,
    /// TUN settings, when the source has any.
    pub tun: Option<Tun>,
    /// Static hosts: name to addresses.
    pub hosts: Vec<(String, Vec<String>)>,
    /// Sub-rules (mihomo `sub-rules`), by name.
    pub sub_rules: Vec<(String, Vec<Rule>)>,
    /// Unmodelled top-level keys from a Clash/Mihomo source, in order.
    pub extra: Map,
}

/// Ports, mode and controller settings.
#[derive(Debug, Clone, Default)]
pub struct General {
    /// Mixed HTTP/SOCKS listening port.
    pub mixed_port: Option<u16>,
    /// HTTP proxy listening port.
    pub http_port: Option<u16>,
    /// SOCKS5 listening port.
    pub socks_port: Option<u16>,
    /// Transparent proxy (redirect) port.
    pub redir_port: Option<u16>,
    /// TProxy port.
    pub tproxy_port: Option<u16>,
    /// Accept connections from other devices.
    pub allow_lan: Option<bool>,
    /// Address the listening ports bind to.
    pub bind_address: Option<String>,
    /// Routing mode: `rule`, `global` or `direct`.
    pub mode: Option<String>,
    /// Log level (`silent`, `error`, `warning`, `info`, `debug`).
    pub log_level: Option<String>,
    /// Whether IPv6 is enabled.
    pub ipv6: Option<bool>,
    /// Address of the RESTful controller API.
    pub external_controller: Option<String>,
    /// Secret of the controller API.
    pub secret: Option<String>,
    /// mihomo `find-process-mode` (`always`, `strict`, `off`).
    pub find_process_mode: Option<String>,
    /// Outbound interface for every connection.
    pub interface_name: Option<String>,
    /// Linux routing mark for every connection.
    pub routing_mark: Option<u32>,
}

/// TUN settings.
#[derive(Debug, Clone, Default)]
pub struct Tun {
    /// Whether TUN is on.
    pub enable: bool,
    /// Network stack (`system`, `gvisor`, `mixed`).
    pub stack: Option<String>,
    /// Set up routes automatically.
    pub auto_route: Option<bool>,
    /// Pick the outbound interface automatically.
    pub auto_detect_interface: Option<bool>,
    /// Enforce strict routing (no leaks around the TUN).
    pub strict_route: Option<bool>,
    /// Interface MTU.
    pub mtu: Option<u32>,
    /// Addresses whose DNS traffic is taken over (`any:53`).
    pub dns_hijack: Vec<String>,
    /// Interface name.
    pub device: Option<String>,
    /// IPv4 addresses (CIDR) of the interface.
    pub inet4_address: Vec<String>,
    /// IPv6 addresses (CIDR) of the interface.
    pub inet6_address: Vec<String>,
    /// Routes sent to the TUN (CIDR); empty means all.
    pub route_address: Vec<String>,
    /// Routes kept out of the TUN (CIDR).
    pub route_exclude_address: Vec<String>,
    /// Unmodelled keys, kept for same-format output.
    pub extra: Map,
}

/// DNS settings, modelled on mihomo's DNS block.
#[derive(Debug, Clone, Default)]
pub struct Dns {
    /// Whether the DNS server is on.
    pub enable: bool,
    /// Whether AAAA answers are returned.
    pub ipv6: Option<bool>,
    /// Address the DNS server listens on.
    pub listen: Option<String>,
    /// `fake-ip`, `redir-host` or `normal`.
    pub enhanced_mode: Option<String>,
    /// IPv4 range handed out in fake-ip mode.
    pub fake_ip_range: Option<String>,
    /// IPv6 range handed out in fake-ip mode.
    pub fake_ip_range6: Option<String>,
    /// Domains that get real answers in fake-ip mode.
    pub fake_ip_filter: Vec<String>,
    /// `blacklist` or `whitelist` for `fake_ip_filter`.
    pub fake_ip_filter_mode: Option<String>,
    /// Plain-IP servers used to resolve the other servers' host names.
    pub default_nameserver: Vec<String>,
    /// Main upstream servers.
    pub nameserver: Vec<String>,
    /// Fallback servers (mihomo `fallback`).
    pub fallback: Vec<String>,
    /// Servers that resolve proxy server host names.
    pub proxy_server_nameserver: Vec<String>,
    /// Servers for connections that go direct.
    pub direct_nameserver: Vec<String>,
    /// Pattern (domain, `+.suffix`, `geosite:x`, `rule-set:x`) to servers.
    pub nameserver_policy: Vec<(String, Vec<String>)>,
    /// Send DNS queries through the routing rules.
    pub respect_rules: Option<bool>,
    /// Answer from [`Config::hosts`].
    pub use_hosts: Option<bool>,
    /// Answer from the system hosts file.
    pub use_system_hosts: Option<bool>,
    /// Prefer HTTP/3 for DoH servers.
    pub prefer_h3: Option<bool>,
    /// Unmodelled keys, kept for same-format output.
    pub extra: Map,
}

/// One outbound node.
#[derive(Debug, Clone, PartialEq)]
pub struct Proxy {
    /// Display name, unique within the config; groups and rules refer to it.
    pub name: String,
    /// Server host name or IP address.
    pub server: String,
    /// Server port.
    pub port: u16,
    /// The protocol and its own settings.
    pub protocol: Protocol,
    /// Stream transport (WebSocket, gRPC...); `None` for plain TCP.
    pub transport: Option<Transport>,
    /// TLS settings; `None` when the protocol is not wrapped in TLS.
    pub tls: Option<Tls>,
    /// Whether UDP is relayed; `None` leaves the client default.
    pub udp: Option<bool>,
    /// Dialer options.
    pub dial: Dial,
    /// Unmodelled keys, kept for same-format output.
    pub extra: Map,
    /// The other forms of this node, when sources of different formats
    /// wrote it differently (see [`Variants`]); `None` when there is no
    /// other form.
    pub variants: Option<Box<Variants>>,
}

/// The forms of one node that sources of different formats wrote
/// differently: the same server, port and credentials, with settings that
/// differ (a provider that answers each client's User-Agent with its own
/// format often fills in different defaults or extra fields).
///
/// [`crate::convert_sources`] keeps one node per endpoint (protocol, server,
/// port, credentials and the transport path or service) and files a form
/// from another format family here when its settings differ. Each target
/// then writes the form read from the format it uses itself, else the
/// node's own form. mihomo output keeps the other forms across a round trip
/// under the vendor key `x-variants` (the family's [`SourceFormat::id`] to a
/// JSON merge patch, RFC 7396, over the node's own mapping) and names the
/// family of the node's own form under `x-origin` when it is not the file's;
/// the Clash and sing-box readers accept both keys.
#[derive(Debug, Clone, PartialEq)]
pub struct Variants {
    /// The format family the node's own fields were read from.
    pub origin: SourceFormat,
    /// The node as sources of other format families wrote it, at most one
    /// per family and none of `origin`'s; never empty. Each is a whole node
    /// whose name and chain are the node's, and no variants of its own.
    pub others: Vec<(SourceFormat, Proxy)>,
}

/// Dialer options shared by all protocols.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Dial {
    /// Outbound interface.
    pub interface: Option<String>,
    /// Linux routing mark.
    pub routing_mark: Option<u32>,
    /// TCP Fast Open.
    pub tfo: Option<bool>,
    /// Multipath TCP.
    pub mptcp: Option<bool>,
    /// `dual`, `ipv4`, `ipv6`, `ipv4-prefer`, `ipv6-prefer`.
    pub ip_version: Option<String>,
    /// Chain through another proxy (mihomo `dialer-proxy`, sing-box `detour`).
    pub detour: Option<String>,
}

/// Protocol-specific fields.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Protocol {
    /// Shadowsocks (including 2022 ciphers).
    Shadowsocks {
        /// Cipher (`aes-128-gcm`, `2022-blake3-aes-128-gcm`...).
        cipher: String,
        /// Password (a Base64 key for 2022 ciphers).
        password: String,
        /// SIP003 plugin.
        plugin: Option<SsPlugin>,
        /// Carry UDP over the TCP connection.
        udp_over_tcp: Option<bool>,
        /// UDP-over-TCP protocol version (1 or 2).
        udp_over_tcp_version: Option<u8>,
    },
    /// ShadowsocksR.
    ShadowsocksR {
        /// Cipher.
        cipher: String,
        /// Password.
        password: String,
        /// Obfuscation (`plain`, `http_simple`, `tls1.2_ticket_auth`...).
        obfs: String,
        /// Obfuscation parameter.
        obfs_param: Option<String>,
        /// Protocol plugin (`origin`, `auth_aes128_md5`...).
        protocol: String,
        /// Protocol plugin parameter.
        protocol_param: Option<String>,
    },
    /// VMess.
    Vmess {
        /// User ID.
        uuid: String,
        /// Alter ID (0 for AEAD).
        alter_id: u32,
        /// Encryption (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`).
        security: String,
        /// Global padding.
        global_padding: Option<bool>,
        /// Authenticated length.
        authenticated_length: Option<bool>,
        /// UDP packet encoding (`packetaddr`, `xudp`).
        packet_encoding: Option<String>,
    },
    /// VLESS.
    Vless {
        /// User ID.
        uuid: String,
        /// Flow control (`xtls-rprx-vision`).
        flow: Option<String>,
        /// UDP packet encoding (`packetaddr`, `xudp`).
        packet_encoding: Option<String>,
        /// VLESS encryption (`none`, or an `mlkem768x25519plus` setting).
        encryption: Option<String>,
    },
    /// Trojan.
    Trojan {
        /// Password.
        password: String,
    },
    /// Hysteria (v1).
    Hysteria {
        /// Authentication string.
        auth: Option<String>,
        /// Upload bandwidth (`100 Mbps` or a number of Mbps).
        up: Option<String>,
        /// Download bandwidth.
        down: Option<String>,
        /// Obfuscation password.
        obfs: Option<String>,
        /// `udp`, `wechat-video` or `faketcp`.
        protocol: Option<String>,
        /// Port-hopping range(s), mihomo syntax: `20000-30000,443`.
        ports: Option<String>,
        /// QUIC stream receive window.
        recv_window_conn: Option<u64>,
        /// QUIC connection receive window.
        recv_window: Option<u64>,
        /// Turn off path MTU discovery.
        disable_mtu_discovery: Option<bool>,
    },
    /// Hysteria 2.
    Hysteria2 {
        /// Password.
        password: String,
        /// Port-hopping range(s), mihomo syntax: `20000-30000,443`.
        ports: Option<String>,
        /// Port-hopping interval in seconds.
        hop_interval: Option<u64>,
        /// Obfuscation type (`salamander`).
        obfs: Option<String>,
        /// Obfuscation password.
        obfs_password: Option<String>,
        /// Upload bandwidth (`100 Mbps` or a number of Mbps).
        up: Option<String>,
        /// Download bandwidth.
        down: Option<String>,
    },
    /// TUIC (v5, or v4 with a token).
    Tuic {
        /// User ID (v5).
        uuid: Option<String>,
        /// Password (v5).
        password: Option<String>,
        /// TUIC v4 token (sing-box supports v5 only).
        token: Option<String>,
        /// Congestion control (`bbr`, `cubic`, `new_reno`).
        congestion_control: Option<String>,
        /// `native` or `quic`.
        udp_relay_mode: Option<String>,
        /// 0-RTT handshake.
        zero_rtt: Option<bool>,
        /// Heartbeat interval (`10s`).
        heartbeat: Option<String>,
    },
    /// AnyTLS.
    AnyTls {
        /// Password.
        password: String,
        /// Seconds between idle-session checks.
        idle_session_check_interval: Option<u64>,
        /// Seconds before an idle session is closed.
        idle_session_timeout: Option<u64>,
        /// Idle sessions kept open at least.
        min_idle_session: Option<u64>,
    },
    /// NaiveProxy: HTTP/2 (or HTTP/3) CONNECT through Chromium's network
    /// stack. TLS is always on; only its SNI, ECH and trusted certificate
    /// apply.
    Naive {
        /// User name.
        username: Option<String>,
        /// Password.
        password: Option<String>,
        /// Headers added to every CONNECT request.
        extra_headers: Vec<(String, String)>,
        /// Number of parallel tunnel connections (0 or unset: one).
        insecure_concurrency: Option<u32>,
        /// HTTP/3 over QUIC (`naive+quic://`) instead of HTTP/2.
        quic: bool,
        /// QUIC congestion control (`bbr`, `bbr2`, `cubic`, `reno`).
        quic_congestion_control: Option<String>,
        /// sing-box UDP over TCP, the only way UDP crosses a NaiveProxy server.
        udp_over_tcp: Option<bool>,
        /// UDP-over-TCP protocol version (1 or 2).
        udp_over_tcp_version: Option<u8>,
    },
    /// WireGuard.
    WireGuard(WireGuard),
    /// SSH.
    Ssh {
        /// User name.
        user: String,
        /// Password.
        password: Option<String>,
        /// Private key (PEM text or a file path).
        private_key: Option<String>,
        /// Passphrase of the private key.
        private_key_passphrase: Option<String>,
        /// Accepted server host keys.
        host_key: Vec<String>,
        /// Accepted host key algorithms.
        host_key_algorithms: Vec<String>,
    },
    /// SOCKS5.
    Socks5 {
        /// User name.
        user: Option<String>,
        /// Password.
        password: Option<String>,
    },
    /// HTTP(S) proxy (CONNECT).
    Http {
        /// User name.
        user: Option<String>,
        /// Password.
        password: Option<String>,
        /// Headers added to every request.
        headers: Vec<(String, String)>,
    },
    /// Snell.
    Snell {
        /// Pre-shared key.
        psk: String,
        /// Protocol version (1 to 5).
        version: Option<u8>,
        /// Obfuscation (`http` or `tls`).
        obfs_mode: Option<String>,
        /// Obfuscation host.
        obfs_host: Option<String>,
    },
    /// mieru.
    Mieru {
        /// User name.
        user: String,
        /// Password.
        password: String,
        /// `TCP` or `UDP`.
        transport: Option<String>,
        /// Port range (`2090-2099`).
        port_range: Option<String>,
        /// Multiplexing level (`MULTIPLEXING_LOW`...).
        multiplexing: Option<String>,
    },
    /// A named direct outbound (mihomo `type: direct`), optionally bound to
    /// an interface or routing mark through `Dial`.
    Direct,
    /// A type the IR does not model; kept verbatim for same-format output.
    Other {
        /// The source's type name.
        kind: String,
    },
}

impl Protocol {
    /// mihomo type name.
    pub fn clash_type(&self) -> &str {
        match self {
            Protocol::Shadowsocks { .. } => "ss",
            Protocol::ShadowsocksR { .. } => "ssr",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Vless { .. } => "vless",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Hysteria { .. } => "hysteria",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Tuic { .. } => "tuic",
            Protocol::AnyTls { .. } => "anytls",
            Protocol::Naive { .. } => "naive",
            Protocol::WireGuard(_) => "wireguard",
            Protocol::Ssh { .. } => "ssh",
            Protocol::Socks5 { .. } => "socks5",
            Protocol::Http { .. } => "http",
            Protocol::Snell { .. } => "snell",
            Protocol::Mieru { .. } => "mieru",
            Protocol::Direct => "direct",
            Protocol::Other { kind } => kind,
        }
    }
}

/// Shadowsocks SIP003 plugin.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum SsPlugin {
    /// simple-obfs: `http` or `tls`.
    Obfs {
        /// `http` or `tls`.
        mode: String,
        /// Host the traffic is disguised as.
        host: Option<String>,
    },
    /// v2ray-plugin (websocket only).
    V2ray {
        /// `websocket`.
        mode: String,
        /// Whether the WebSocket runs over TLS.
        tls: bool,
        /// Host header (and SNI).
        host: Option<String>,
        /// WebSocket path.
        path: Option<String>,
        /// Multiplexing.
        mux: Option<bool>,
        /// Skip certificate verification.
        skip_cert_verify: Option<bool>,
    },
    /// shadow-tls wrapper.
    ShadowTls {
        /// Handshake server name.
        host: String,
        /// Password (v2 and v3).
        password: Option<String>,
        /// Protocol version (1 to 3).
        version: u8,
    },
    /// Any other plugin, by name with raw options.
    Other {
        /// Plugin name.
        name: String,
        /// Plugin options as the source wrote them.
        opts: Value,
    },
}

/// WireGuard settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WireGuard {
    /// Local private key (Base64).
    pub private_key: String,
    /// Peer public key (Base64).
    pub public_key: String,
    /// Pre-shared key (Base64).
    pub pre_shared_key: Option<String>,
    /// Local IPv4 address.
    pub ip: Option<String>,
    /// Local IPv6 address.
    pub ipv6: Option<String>,
    /// Peer allowed IPs (CIDR).
    pub allowed_ips: Vec<String>,
    /// Reserved bytes (Cloudflare WARP client ID).
    pub reserved: Option<Vec<u8>>,
    /// Interface MTU.
    pub mtu: Option<u32>,
    /// Persistent keepalive interval in seconds.
    pub keepalive: Option<u32>,
    /// Extra peers beyond the first (mihomo `peers:`), kept raw.
    pub extra_peers: Vec<Value>,
}

/// Stream transport.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Transport {
    /// WebSocket.
    Ws {
        /// Request path.
        path: String,
        /// Host header.
        host: Option<String>,
        /// Other request headers.
        headers: Vec<(String, String)>,
        /// Bytes of early data sent with the handshake.
        max_early_data: Option<u32>,
        /// Header that carries early data (`Sec-WebSocket-Protocol`).
        early_data_header: Option<String>,
    },
    /// HTTPUpgrade.
    HttpUpgrade {
        /// Request path.
        path: String,
        /// Host header.
        host: Option<String>,
        /// Other request headers.
        headers: Vec<(String, String)>,
    },
    /// gRPC.
    Grpc {
        /// gRPC service name.
        service_name: String,
    },
    /// HTTP/2.
    H2 {
        /// Host names; one is picked per request.
        hosts: Vec<String>,
        /// Request path.
        path: String,
    },
    /// HTTP/1.1 header obfuscation (mihomo `network: http`).
    Http {
        /// Request method.
        method: Option<String>,
        /// Request paths; one is picked per request.
        paths: Vec<String>,
        /// Host names; one is picked per request.
        hosts: Vec<String>,
        /// Request headers, each with its values.
        headers: Vec<(String, Vec<String>)>,
    },
    /// XHTTP / SplitHTTP (mihomo only).
    Xhttp {
        /// Request path.
        path: String,
        /// Host header.
        host: Option<String>,
        /// `auto`, `packet-up`, `stream-up` or `stream-one`.
        mode: Option<String>,
        /// The whole source mapping, for same-format output.
        raw: Value,
    },
    /// QUIC (V2Ray).
    Quic,
}

impl Transport {
    /// The mihomo `network` name: `ws`, `httpupgrade`, `grpc`, `h2`,
    /// `http`, `xhttp` or `quic`.
    pub fn name(&self) -> &'static str {
        match self {
            Transport::Ws { .. } => "ws",
            Transport::HttpUpgrade { .. } => "httpupgrade",
            Transport::Grpc { .. } => "grpc",
            Transport::H2 { .. } => "h2",
            Transport::Http { .. } => "http",
            Transport::Xhttp { .. } => "xhttp",
            Transport::Quic => "quic",
        }
    }
}

/// TLS settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Tls {
    /// Whether TLS is on.
    pub enabled: bool,
    /// Server name sent in the handshake.
    pub sni: Option<String>,
    /// Skip certificate verification.
    pub insecure: Option<bool>,
    /// ALPN protocols, in order of preference.
    pub alpn: Vec<String>,
    /// uTLS client fingerprint (`chrome`, `firefox`...).
    pub utls: Option<String>,
    /// Certificate SHA-256 pin (mihomo `fingerprint`).
    pub cert_fingerprint: Option<String>,
    /// REALITY settings.
    pub reality: Option<Reality>,
    /// ECH config (base64, as mihomo `ech-opts.config`).
    pub ech: Option<EchOpts>,
    /// Client certificate (PEM text or a file path).
    pub client_cert: Option<String>,
    /// Client private key (PEM text or a file path).
    pub client_key: Option<String>,
    /// Trusted server certificate: PEM text, or a file path when it holds no
    /// PEM block (sing-box `certificate` / `certificate_path`, mihomo `ca`).
    /// Read for NaiveProxy nodes only.
    pub certificate: Option<String>,
}

/// REALITY settings (VLESS and Trojan over TLS).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Reality {
    /// Server public key.
    pub public_key: String,
    /// Short ID (hex).
    pub short_id: String,
}

/// Encrypted Client Hello settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EchOpts {
    /// Whether ECH is on.
    pub enable: bool,
    /// ECH config list (Base64); `None` to look it up in DNS.
    pub config: Option<String>,
}

/// A proxy group.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    /// Display name, unique among nodes and groups.
    pub name: String,
    /// How the group picks a member.
    pub kind: GroupKind,
    /// Node, group or policy names, in order.
    pub members: Vec<String>,
    /// Proxy providers whose nodes join the group.
    pub use_providers: Vec<String>,
    /// Health-check URL.
    pub url: Option<String>,
    /// Health-check interval in seconds.
    pub interval: Option<u64>,
    /// Latency difference (ms) below which url-test keeps its pick.
    pub tolerance: Option<u64>,
    /// Health-check timeout in milliseconds.
    pub timeout: Option<u64>,
    /// Check only while the group is in use.
    pub lazy: Option<bool>,
    /// Regex a member's name must match.
    pub filter: Option<String>,
    /// Regex that excludes members by name.
    pub exclude_filter: Option<String>,
    /// Node types excluded (`ss|http`).
    pub exclude_type: Option<String>,
    /// Include every node and provider.
    pub include_all: bool,
    /// Include every node.
    pub include_all_proxies: bool,
    /// Include every provider.
    pub include_all_providers: bool,
    /// Hide the group in the client's UI.
    pub hidden: Option<bool>,
    /// Icon URL.
    pub icon: Option<String>,
    /// Unmodelled keys, kept for same-format output.
    pub extra: Map,
}

/// How a group picks its member.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum GroupKind {
    /// Picked by hand.
    Select,
    /// The fastest member by health check.
    UrlTest,
    /// The first member that is up.
    Fallback,
    /// Spreads connections over the members.
    LoadBalance {
        /// `consistent-hashing`, `round-robin` or `sticky-sessions`.
        strategy: Option<String>,
    },
    /// Chains the members, first to last.
    Relay,
    /// A type the IR does not model, by name.
    Other(String),
}

impl GroupKind {
    /// mihomo type name (`select`, `url-test`...).
    pub fn clash_type(&self) -> &str {
        match self {
            GroupKind::Select => "select",
            GroupKind::UrlTest => "url-test",
            GroupKind::Fallback => "fallback",
            GroupKind::LoadBalance { .. } => "load-balance",
            GroupKind::Relay => "relay",
            GroupKind::Other(s) => s,
        }
    }
}

/// One routing rule: a matcher and a target (policy or group name).
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// What the rule matches.
    pub matcher: Matcher,
    /// Target policy; empty for sub-matchers inside AND/OR/NOT.
    pub target: String,
    /// Do not resolve the domain to match IP rules (`no-resolve`).
    pub no_resolve: bool,
    /// `src` flag on IP rules (mihomo).
    pub src: bool,
    /// Original text, for diagnostics.
    pub raw: String,
}

/// What a rule matches.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Matcher {
    /// Exact domain.
    Domain(String),
    /// Domain or any subdomain of it.
    DomainSuffix(String),
    /// Domain containing the text.
    DomainKeyword(String),
    /// Domain matching the regex.
    DomainRegex(String),
    /// Domain matching a `*`/`?` wildcard.
    DomainWildcard(String),
    /// Geosite category.
    Geosite(String),
    /// Destination IP in a GeoIP country code.
    Geoip(String),
    /// Source IP in a GeoIP country code.
    SrcGeoip(String),
    /// Destination IP in a CIDR (IPv4 or IPv6).
    IpCidr(String),
    /// Source IP in a CIDR.
    SrcIpCidr(String),
    /// Destination IP in an autonomous system.
    IpAsn(String),
    /// Source IP in an autonomous system.
    SrcIpAsn(String),
    /// Destination IP whose last bits match.
    IpSuffix(String),
    /// Destination port or range.
    DstPort(String),
    /// Source port or range.
    SrcPort(String),
    /// Inbound listening port.
    InPort(String),
    /// Inbound type (`HTTP`, `SOCKS5`, `TUN`...).
    InType(String),
    /// Inbound user name.
    InUser(String),
    /// Inbound name.
    InName(String),
    /// Process name.
    ProcessName(String),
    /// Process path.
    ProcessPath(String),
    /// Process name matching the regex.
    ProcessNameRegex(String),
    /// Process path matching the regex.
    ProcessPathRegex(String),
    /// Linux user ID.
    Uid(String),
    /// `tcp` or `udp`.
    Network(String),
    /// DSCP value.
    Dscp(String),
    /// A rule provider, by name.
    RuleSet(String),
    /// Every sub-matcher matches.
    And(Vec<Matcher>),
    /// Any sub-matcher matches.
    Or(Vec<Matcher>),
    /// The sub-matcher does not match.
    Not(Box<Matcher>),
    /// The matcher, then the sub-rules named by the string ([`Config::sub_rules`]).
    SubRule(Box<Matcher>, String),
    /// Everything (the final rule).
    Match,
    /// Unknown type, kept as `TYPE,payload`.
    Other(String, String),
}

/// A rule provider (rule set).
#[derive(Debug, Clone, PartialEq)]
pub struct RuleProvider {
    /// Name rules refer to.
    pub name: String,
    /// `http`, `file` or `inline`.
    pub kind: String,
    /// `domain`, `ipcidr` or `classical`.
    pub behavior: String,
    /// `yaml`, `text` or `mrs`.
    pub format: Option<String>,
    /// Download URL (`http` providers).
    pub url: Option<String>,
    /// Local file path.
    pub path: Option<String>,
    /// Update interval in seconds.
    pub interval: Option<u64>,
    /// Node or group the download goes through.
    pub proxy: Option<String>,
    /// Inline payload (for `inline` providers or caller-supplied content).
    pub payload: Vec<String>,
    /// Unmodelled keys, kept for same-format output.
    pub extra: Map,
}
