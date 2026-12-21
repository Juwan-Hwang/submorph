//! Shadowrocket `.conf` output: `[General]` (DNS included), `[Proxy]`,
//! `[Proxy Group]`, `[Rule]` and `[Host]`.
//!
//! Syntax follows the Shadowrocket manual maintained from the official
//! group's keyword list (github.com/LOWERTOP/Shadowrocket, sections
//! 通用参数, 编写本地节点, 规则类型, Hosts) and its `lazy_group.conf`. Node
//! keys the manual does not list (`peer`, `allowInsecure`, `xtls`, `pbk`,
//! `sid`, `fp`, `obfs`, `obfsParam`, `path`) are the keys of Shadowrocket's own
//! share links, which its config parser shares.

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::model::*;
use crate::output::iosutil::{self, DomainPat, FlatRule, ProviderPlan};
use std::collections::{HashMap, HashSet};

const CLIENT: &str = "Shadowrocket";

/// Policy names built into Shadowrocket; a node or group may not use them.
const BUILTINS: &[&str] = &[
    "DIRECT",
    "PROXY",
    "REJECT",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-200",
    "REJECT-IMG",
    "REJECT-TINYGIF",
    "REJECT-VIDEO",
    "REJECT-DROP",
    "REJECT-NO-DROP",
    "TAILSCALE",
];

/// Shadowrocket's own defaults for the two TUN lists (from its default
/// configuration), so the generated file behaves like a stock one.
const SKIP_PROXY: &str =
    "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,localhost,*.local,captive.apple.com";
const TUN_EXCLUDED: &str = "10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,255.255.255.255/32,239.255.255.250/32";

/// Renders a config as a Shadowrocket `.conf` file.
pub fn render(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    let mut r = Renderer::new(cfg, d);
    r.run(opts)
}

struct Renderer<'a> {
    cfg: &'a Config,
    d: &'a mut Diagnostics,
    /// Input name to output name, for nodes and groups.
    names: HashMap<String, String>,
    /// Nodes that were written (input names).
    nodes_ok: HashSet<String>,
    /// Named direct outbounds, rewritten to DIRECT.
    direct_alias: HashSet<String>,
    /// Groups that are written (input names).
    groups_ok: HashSet<String>,
    providers: HashMap<String, ProviderPlan>,
    /// Providers whose inline entries were already reported.
    inline_reported: HashSet<String>,
}

impl<'a> Renderer<'a> {
    fn new(cfg: &'a Config, d: &'a mut Diagnostics) -> Self {
        Renderer {
            cfg,
            d,
            names: HashMap::new(),
            nodes_ok: HashSet::new(),
            direct_alias: HashSet::new(),
            groups_ok: HashSet::new(),
            providers: HashMap::new(),
            inline_reported: HashSet::new(),
        }
    }

    fn run(&mut self, opts: &ConvertOptions) -> String {
        let cfg = self.cfg;
        self.assign_names();

        // ---- groups and rules to render
        let bare = cfg.groups.is_empty() && cfg.rules.is_empty();
        let (groups, rules): (Vec<Group>, Vec<Rule>) = if bare && opts.add_defaults {
            self.d.info(
                Kind::Repaired,
                "proxy-groups",
                None,
                "the input has no groups or rules; added `FINAL,PROXY`, which uses the node selected on Shadowrocket's home screen",
            );
            (
                Vec::new(),
                vec![Rule {
                    matcher: Matcher::Match,
                    target: "PROXY".into(),
                    no_resolve: false,
                    src: false,
                    raw: "FINAL,PROXY".into(),
                }],
            )
        } else {
            (cfg.groups.clone(), cfg.rules.clone())
        };

        // ---- proxies
        let mut proxy_lines = Vec::new();
        for p in &cfg.proxies {
            if let Some(line) = self.proxy_line(p) {
                self.nodes_ok.insert(p.name.clone());
                proxy_lines.push(line);
            }
        }

        // ---- groups
        for g in &groups {
            match &g.kind {
                GroupKind::Relay => self.d.error(
                    Kind::Unsupported,
                    group_loc(&g.name),
                    Some("type"),
                    "Shadowrocket config files cannot declare a relay (proxy chain); set \"代理通过\" on the node in the app instead. Group dropped, rules using it are dropped",
                ),
                _ => {
                    self.groups_ok.insert(g.name.clone());
                }
            }
        }
        let mut group_lines = Vec::new();
        for g in &groups {
            if self.groups_ok.contains(&g.name) {
                group_lines.push(self.group_line(g));
            }
        }

        // ---- rule providers
        for p in &cfg.rule_providers {
            let plan = iosutil::plan_provider(p, CLIENT, self.d);
            if let ProviderPlan::Unusable(why) = &plan {
                self.d.error(
                    Kind::Unsupported,
                    format!("rule-provider {:?}", p.name),
                    None,
                    format!("not converted: {why}"),
                );
            }
            self.providers.insert(p.name.clone(), plan);
        }

        // ---- rules
        let flat = iosutil::flatten_rules(&rules, cfg, self.d);
        let mut rule_lines = Vec::new();
        let mut has_final = false;
        for fr in &flat {
            if fr.matcher == Matcher::Match {
                match self.target(&fr.target) {
                    Some(t) => {
                        rule_lines.push(format!("FINAL,{t}"));
                        has_final = true;
                    }
                    None => self.d.error(
                        Kind::Unsupported,
                        rule_loc(fr.index, &fr.raw),
                        None,
                        format!(
                            "target {:?} does not exist or was dropped; FINAL,DIRECT used instead",
                            fr.target
                        ),
                    ),
                }
                continue;
            }
            rule_lines.extend(self.rule_lines(fr));
        }
        if !has_final && !(rules.is_empty() && !opts.add_defaults) {
            if !rules.is_empty() {
                self.d.info(
                    Kind::Repaired,
                    "rules",
                    None,
                    "no usable MATCH rule; added `FINAL,DIRECT` (what mihomo does with unmatched traffic)",
                );
            }
            rule_lines.push("FINAL,DIRECT".into());
        }

        // ---- assemble
        let mut out = String::new();
        out.push_str("# Shadowrocket configuration generated by submorph\n");
        out.push_str("[General]\n");
        for l in self.general_lines() {
            out.push_str(&l);
            out.push('\n');
        }
        out.push_str("\n[Proxy]\n");
        for l in &proxy_lines {
            out.push_str(l);
            out.push('\n');
        }
        out.push_str("\n[Proxy Group]\n");
        for l in &group_lines {
            out.push_str(l);
            out.push('\n');
        }
        out.push_str("\n[Rule]\n");
        for l in &rule_lines {
            out.push_str(l);
            out.push('\n');
        }
        let hosts = self.host_lines();
        if !hosts.is_empty() {
            out.push_str("\n[Host]\n");
            for l in &hosts {
                out.push_str(l);
                out.push('\n');
            }
        }
        out
    }

    // ------------------------------------------------------------- names

    /// Output names: no `,` or `=` (they end a name or a member), no leading
    /// comment marker, no clash with a built-in policy, unique.
    fn assign_names(&mut self) {
        let cfg = self.cfg;
        let mut used: HashSet<String> = HashSet::new();
        let all: Vec<(String, String)> = cfg
            .proxies
            .iter()
            .map(|p| (p.name.clone(), proxy_loc(&p.name)))
            .chain(
                cfg.groups
                    .iter()
                    .map(|g| (g.name.clone(), group_loc(&g.name))),
            )
            .collect();
        for (name, loc) in all {
            if self.names.contains_key(&name) {
                continue;
            }
            let mut n: String = name
                .chars()
                .map(|c| match c {
                    ',' => '，',
                    '=' => '＝',
                    '\n' | '\r' | '\t' => ' ',
                    c => c,
                })
                .collect();
            n = n.trim().to_string();
            if n.is_empty() {
                n = "unnamed".into();
            }
            if n.starts_with('#') || n.starts_with(';') || n.starts_with("//") || n.starts_with('[')
            {
                n.insert(0, '_');
            }
            if BUILTINS.contains(&n.as_str()) {
                n.push_str("-1");
            }
            let base = n.clone();
            let mut k = 2;
            while used.contains(&n) {
                n = format!("{base}-{k}");
                k += 1;
            }
            if n != name {
                self.d.info(
                    Kind::Renamed,
                    loc,
                    Some("name"),
                    format!("renamed to {n:?} (Shadowrocket names cannot contain `,` or `=`, start with a comment marker, or reuse a built-in policy name)"),
                );
            }
            used.insert(n.clone());
            self.names.insert(name, n);
        }
    }

    fn out_name(&self, n: &str) -> String {
        self.names.get(n).cloned().unwrap_or_else(|| n.to_string())
    }

    // ----------------------------------------------------------- proxies

    /// One `[Proxy]` line, or `None` (reported) when the node cannot be written.
    fn proxy_line(&mut self, p: &Proxy) -> Option<String> {
        let loc = proxy_loc(&p.name);
        let mut kv = Params::new(loc.clone());
        let tls = p.tls.clone().unwrap_or_default();
        let ty: &str;
        let mut positional: Vec<String> = Vec::new();
        let drop = |d: &mut Diagnostics, why: String| {
            d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("{why}; node dropped"),
            );
            None
        };
        if tls.reality.is_some()
            && matches!(
                p.transport,
                Some(Transport::Ws { .. } | Transport::HttpUpgrade { .. })
            )
        {
            return drop(
                self.d,
                "REALITY cannot run over WebSocket or HTTPUpgrade (Xray-core, which Shadowrocket uses, rejects it)".into(),
            );
        }
        let mut udp_capable = true;
        let mut implicit_udp = false;
        match &p.protocol {
            Protocol::Shadowsocks {
                cipher,
                password,
                plugin,
                udp_over_tcp,
                ..
            } => {
                ty = "ss";
                kv.push("method", cipher, self.d);
                kv.push("password", password, self.d);
                match plugin {
                    None => {}
                    Some(SsPlugin::Obfs { mode, host }) => {
                        kv.push("obfs", mode, self.d);
                        if let Some(h) = host {
                            kv.push("obfs-host", h, self.d);
                        }
                    }
                    Some(SsPlugin::V2ray {
                        mode,
                        tls: v_tls,
                        host,
                        path,
                        mux,
                        skip_cert_verify,
                    }) => {
                        if !mode.eq_ignore_ascii_case("websocket") {
                            return drop(
                                self.d,
                                format!(
                                    "v2ray-plugin mode {mode:?} is not supported by Shadowrocket (websocket only)"
                                ),
                            );
                        }
                        kv.push("obfs", "websocket", self.d);
                        if let Some(path) = path {
                            kv.push("path", path, self.d);
                        }
                        if let Some(h) = host {
                            kv.push("obfsParam", h, self.d);
                        }
                        if *v_tls {
                            kv.push("tls", "true", self.d);
                            if let Some(h) = host {
                                kv.push("peer", h, self.d);
                            }
                            if *skip_cert_verify == Some(true) {
                                kv.push("allowInsecure", "1", self.d);
                            }
                        }
                        if *mux == Some(true) {
                            self.d.info(
                                Kind::FieldDropped,
                                &loc,
                                Some("plugin-opts.mux"),
                                "v2ray-plugin mux has no Shadowrocket key; dropped",
                            );
                        }
                    }
                    Some(SsPlugin::ShadowTls { .. }) => {
                        return drop(
                            self.d,
                            "Shadowrocket's config syntax has no ShadowTLS wrapper for Shadowsocks"
                                .into(),
                        );
                    }
                    Some(SsPlugin::Other { name, .. }) => {
                        return drop(self.d, format!("plugin {name:?} is not supported"));
                    }
                }
                if *udp_over_tcp == Some(true) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("udp-over-tcp"),
                        "Shadowrocket has no UDP-over-TCP for Shadowsocks; UDP is relayed natively if the server allows it",
                    );
                }
            }
            Protocol::Vmess {
                uuid,
                alter_id,
                security,
                global_padding,
                authenticated_length,
                packet_encoding,
            } => {
                ty = "vmess";
                let method = if security.is_empty() {
                    "auto"
                } else {
                    security
                };
                kv.push("method", method, self.d);
                kv.push("password", uuid, self.d);
                kv.push("alterId", &alter_id.to_string(), self.d);
                if global_padding.is_some()
                    || authenticated_length.is_some()
                    || packet_encoding.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "global-padding / authenticated-length / packet-encoding have no Shadowrocket keys; dropped",
                    );
                }
                if tls.enabled {
                    self.tls_params(p, &tls, &mut kv, true);
                }
                if let Err(e) = self.transport_params(p, &mut kv) {
                    return drop(self.d, e);
                }
            }
            Protocol::Vless {
                uuid,
                flow,
                packet_encoding,
                encryption,
            } => {
                ty = "vless";
                if let Some(enc) = encryption
                    && !enc.is_empty()
                    && enc != "none"
                {
                    return drop(
                        self.d,
                        "VLESS encryption has no Shadowrocket config key".into(),
                    );
                }
                kv.push("password", uuid, self.d);
                if tls.enabled {
                    self.tls_params(p, &tls, &mut kv, true);
                }
                match flow.as_deref() {
                    None | Some("") => {}
                    Some("xtls-rprx-vision") => kv.push("xtls", "2", self.d),
                    Some("xtls-rprx-direct") => kv.push("xtls", "1", self.d),
                    Some(f) => return drop(self.d, format!("flow {f:?} is not supported")),
                }
                if packet_encoding.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("packet-encoding"),
                        "no Shadowrocket key; dropped",
                    );
                }
                if let Err(e) = self.transport_params(p, &mut kv) {
                    return drop(self.d, e);
                }
            }
            Protocol::Trojan { password } => {
                ty = "trojan";
                kv.push("password", password, self.d);
                self.tls_params(p, &tls, &mut kv, false);
                if let Err(e) = self.transport_params(p, &mut kv) {
                    return drop(self.d, e);
                }
            }
            Protocol::Hysteria {
                auth,
                up,
                down,
                obfs,
                protocol,
                ports,
                recv_window_conn,
                recv_window,
                disable_mtu_discovery,
            } => {
                ty = "hysteria";
                implicit_udp = true;
                if let Some(a) = auth {
                    kv.push("auth", a, self.d);
                }
                if let Some(o) = obfs {
                    kv.push("obfsParam", o, self.d);
                }
                if let Some(pr) = protocol {
                    kv.push("protocol", pr, self.d);
                }
                if let Some(u) = iosutil::mbps(up) {
                    kv.push("upmbps", &u.to_string(), self.d);
                }
                if let Some(u) = iosutil::mbps(down) {
                    kv.push("downmbps", &u.to_string(), self.d);
                }
                self.tls_params(p, &tls, &mut kv, false);
                self.hop_ports(ports, &mut kv);
                if recv_window_conn.is_some()
                    || recv_window.is_some()
                    || disable_mtu_discovery.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "recv-window / disable-mtu-discovery have no Shadowrocket keys; dropped",
                    );
                }
            }
            Protocol::Hysteria2 {
                password,
                ports,
                hop_interval,
                obfs,
                obfs_password,
                up,
                down,
            } => {
                ty = "hysteria2";
                implicit_udp = true;
                kv.push("auth", password, self.d);
                if let Some(o) = obfs {
                    kv.push("obfs", o, self.d);
                    if let Some(op) = obfs_password {
                        kv.push("obfsParam", op, self.d);
                    }
                }
                self.tls_params(p, &tls, &mut kv, false);
                self.hop_ports(ports, &mut kv);
                if let Some(i) = hop_interval {
                    kv.push("keepalive", &i.to_string(), self.d);
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("hop-interval"),
                        "written as `keepalive`, the key Shadowrocket Hysteria2 share links use for the hop interval (not in the config manual)",
                    );
                }
                if let Some(u) = iosutil::mbps(up) {
                    kv.push("upmbps", &u.to_string(), self.d);
                }
                if let Some(u) = iosutil::mbps(down) {
                    kv.push("downmbps", &u.to_string(), self.d);
                }
            }
            Protocol::Tuic {
                uuid,
                password,
                token,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                heartbeat,
            } => {
                ty = "tuic";
                implicit_udp = true;
                let Some(uuid) = uuid else {
                    let _ = token;
                    return drop(
                        self.d,
                        "TUIC v4 (token) is not supported by Shadowrocket config files".into(),
                    );
                };
                kv.push("password", password.as_deref().unwrap_or(""), self.d);
                kv.push("user", uuid, self.d);
                self.tls_params(p, &tls, &mut kv, false);
                if congestion_control.is_some()
                    || udp_relay_mode.is_some()
                    || zero_rtt.is_some()
                    || heartbeat.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "congestion-controller / udp-relay-mode / reduce-rtt / heartbeat have no documented Shadowrocket config keys; dropped (the client uses its defaults)",
                    );
                }
            }
            Protocol::AnyTls {
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
            } => {
                ty = "anytls";
                kv.push("password", password, self.d);
                self.tls_params(p, &tls, &mut kv, false);
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    None,
                    "Shadowrocket supports AnyTLS (2.2.64+) but its manual does not document the config-file line; written as `anytls` with the share-link keys (password, peer, allowInsecure, fp). Re-add the node from its anytls:// link if the client rejects it",
                );
                if idle_session_check_interval.is_some()
                    || idle_session_timeout.is_some()
                    || min_idle_session.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "idle-session settings have no Shadowrocket keys; dropped",
                    );
                }
            }
            Protocol::WireGuard(wg) => {
                ty = "wireguard";
                implicit_udp = true;
                if wg.pre_shared_key.is_some() {
                    return drop(
                        self.d,
                        "WireGuard pre-shared-key has no documented Shadowrocket config key and the tunnel cannot work without it; import the WireGuard [Interface]/[Peer] text in the app instead".into(),
                    );
                }
                kv.push("privateKey", &wg.private_key, self.d);
                kv.push("publicKey", &wg.public_key, self.d);
                match &wg.ip {
                    Some(ip) => {
                        let ip = ip.split('/').next().unwrap_or(ip);
                        kv.push("ip", ip, self.d);
                    }
                    None => {
                        return drop(
                            self.d,
                            "WireGuard node has no IPv4 address (`ip`), which Shadowrocket requires".into(),
                        );
                    }
                }
                if let Some(m) = wg.mtu {
                    kv.push("mtu", &m.to_string(), self.d);
                }
                if let Some(k) = wg.keepalive {
                    kv.push("keepalive", &k.to_string(), self.d);
                }
                if let Some(r) = &wg.reserved {
                    let s: Vec<String> = r.iter().map(|b| b.to_string()).collect();
                    kv.push("reserved", &s.join("/"), self.d);
                }
                if wg.ipv6.is_some() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("ipv6"),
                        "the WireGuard IPv6 address has no documented Shadowrocket config key; the tunnel carries IPv4 only",
                    );
                }
                let full = wg.allowed_ips.is_empty()
                    || wg
                        .allowed_ips
                        .iter()
                        .all(|a| a == "0.0.0.0/0" || a == "::/0");
                if !full {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("allowed-ips"),
                        "Shadowrocket routes all traffic through the node; allowed-ips dropped",
                    );
                }
                if !wg.extra_peers.is_empty() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("peers"),
                        "only the first WireGuard peer is written",
                    );
                }
            }
            Protocol::Socks5 { user, password } => {
                ty = if tls.enabled { "socks5-tls" } else { "socks5" };
                if user.is_some() || password.is_some() {
                    positional.push(user.clone().unwrap_or_default());
                    positional.push(password.clone().unwrap_or_default());
                }
                if tls.enabled {
                    self.plain_tls_params(p, &tls, &mut kv);
                }
            }
            Protocol::Http {
                user,
                password,
                headers,
            } => {
                ty = if tls.enabled { "https" } else { "http" };
                udp_capable = false;
                if user.is_some() || password.is_some() {
                    positional.push(user.clone().unwrap_or_default());
                    positional.push(password.clone().unwrap_or_default());
                }
                if tls.enabled {
                    self.plain_tls_params(p, &tls, &mut kv);
                }
                if !headers.is_empty() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("headers"),
                        "Shadowrocket HTTP nodes take no custom headers; dropped",
                    );
                }
            }
            Protocol::Snell {
                psk,
                version,
                obfs_mode,
                obfs_host,
            } => {
                ty = "snell";
                if let Some(v) = version
                    && *v > 3
                {
                    return drop(
                        self.d,
                        format!("Snell v{v} is not supported (Shadowrocket supports Snell v1-v3)"),
                    );
                }
                kv.push("password", psk, self.d);
                if let Some(v) = version {
                    kv.push("version", &v.to_string(), self.d);
                }
                if let Some(m) = obfs_mode {
                    kv.push("obfs", m, self.d);
                }
                if let Some(h) = obfs_host {
                    kv.push("obfs-host", h, self.d);
                }
            }
            Protocol::Direct => {
                self.direct_alias.insert(p.name.clone());
                self.d.info(
                    Kind::Approximated,
                    &loc,
                    None,
                    "named direct outbound: groups and rules that use it point at DIRECT instead",
                );
                return None;
            }
            // Shadowrocket's manual lists SSR, SSH and Mieru as supported
            // protocols, but its "local node" syntax for config files covers
            // only ss, vmess, vless, http(s), socks5(-tls), trojan, hysteria,
            // hysteria2, tuic, juicity, wireguard and snell
            // (https://github.com/LOWERTOP/Shadowrocket#编写本地节点), and no
            // other public source documents the rest; a guessed line could
            // make the whole profile fail to load. Point at the import paths
            // the manual does document instead.
            Protocol::ShadowsocksR { .. } | Protocol::Ssh { .. } | Protocol::Mieru { .. } => {
                let how = if matches!(p.protocol, Protocol::ShadowsocksR { .. }) {
                    "import its ssr:// share link (`submorph -t uri`) or a subscription in the app instead"
                } else {
                    "add it in the app (+ > Type), or import a Clash YAML config of it (`submorph -t mihomo`), which Shadowrocket also opens"
                };
                return drop(
                    self.d,
                    format!(
                        "Shadowrocket supports {} nodes, but its config-file ([Proxy]) syntax for them is undocumented; {how}",
                        p.protocol.clash_type()
                    ),
                );
            }
            // Its `http2` type is a plain HTTP/2 proxy (no NaiveProxy padding)
            // and its config syntax has no naive type
            Protocol::Naive { .. } => {
                return drop(
                    self.d,
                    "Shadowrocket has no NaiveProxy node type in its config files".into(),
                );
            }
            Protocol::Other { kind } => {
                return drop(
                    self.d,
                    format!("type {kind:?} is not supported by Shadowrocket"),
                );
            }
        }
        if implicit_udp || (udp_capable && p.udp == Some(true)) {
            kv.push("udp", "1", self.d);
        }
        if p.dial.tfo == Some(true) {
            kv.push("tfo", "1", self.d);
        }
        if let Some(det) = &p.dial.detour {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("dialer-proxy"),
                format!("Shadowrocket config files cannot chain nodes; set \"代理通过\" to {det:?} on this node in the app"),
            );
        }
        iosutil::report_dial(p, CLIENT, false, self.d);
        iosutil::report_extra(p, CLIENT, self.d);
        let mut line = format!(
            "{} = {},{},{}",
            self.out_name(&p.name),
            ty,
            p.server,
            p.port
        );
        for x in positional {
            line.push(',');
            line.push_str(&kv.quote("user/password", &x, self.d));
        }
        for x in kv.items {
            line.push(',');
            line.push_str(&x);
        }
        Some(line)
    }

    /// TLS keys shared by vmess / vless / trojan / hysteria / tuic / anytls.
    fn tls_params(&mut self, p: &Proxy, t: &Tls, kv: &mut Params, flag: bool) {
        let loc = proxy_loc(&p.name);
        if flag {
            kv.push("tls", "true", self.d);
        }
        if let Some(s) = &t.sni {
            kv.push("peer", s, self.d);
        }
        if t.insecure == Some(true) {
            kv.push("allowInsecure", "1", self.d);
        }
        if let Some(first) = t.alpn.first() {
            kv.push("alpn", first, self.d);
            if t.alpn.len() > 1 {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("alpn"),
                    format!(
                        "only the first ALPN ({first}) is written: a comma would end the parameter"
                    ),
                );
            }
        }
        if let Some(fp) = &t.utls {
            kv.push("fp", fp, self.d);
        }
        if let Some(r) = &t.reality {
            kv.push("pbk", &r.public_key, self.d);
            if !r.short_id.is_empty() {
                kv.push("sid", &r.short_id, self.d);
            }
        }
        self.tls_drops(p, t);
    }

    /// TLS for socks5-tls / https: only skipping verification is documented.
    fn plain_tls_params(&mut self, p: &Proxy, t: &Tls, kv: &mut Params) {
        if let Some(s) = &t.sni {
            kv.push("peer", s, self.d);
        }
        if t.insecure == Some(true) {
            kv.push("skip-common-name-verify", "true", self.d);
        }
        if !t.alpn.is_empty() || t.utls.is_some() || t.reality.is_some() {
            self.d.info(
                Kind::FieldDropped,
                proxy_loc(&p.name),
                None,
                "alpn / client-fingerprint / reality are not available on Shadowrocket HTTPS and SOCKS5-TLS nodes; dropped",
            );
        }
        self.tls_drops(p, t);
    }

    fn tls_drops(&mut self, p: &Proxy, t: &Tls) {
        let loc = proxy_loc(&p.name);
        if t.cert_fingerprint.is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("fingerprint"),
                "certificate pinning has no documented Shadowrocket config key; dropped (the certificate is verified normally)",
            );
        }
        if t.ech.as_ref().is_some_and(|e| e.enable) {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("ech-opts"),
                "ECH has no Shadowrocket config key; dropped",
            );
        }
        if t.client_cert.is_some() || t.client_key.is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("certificate"),
                "TLS client certificates cannot be set in a Shadowrocket config file; dropped",
            );
        }
    }

    /// Port hopping for Hysteria / Hysteria2 (`mport`, the share-link key).
    fn hop_ports(&mut self, ports: &Option<String>, kv: &mut Params) {
        let Some(ports) = ports else { return };
        let ports = ports.replace('/', ",");
        kv.push("mport", &ports, self.d);
        self.d.info(
            Kind::Approximated,
            &kv.loc,
            Some("ports"),
            "port hopping written as `mport` (Shadowrocket's share-link key; the config manual does not list it)",
        );
    }

    /// Transport keys: `obfs` + `path` + `obfsParam` (the Host header).
    fn transport_params(&mut self, p: &Proxy, kv: &mut Params) -> Result<(), String> {
        let loc = proxy_loc(&p.name);
        let Some(t) = &p.transport else {
            return Ok(());
        };
        let host_of = |host: &Option<String>, headers: &[(String, String)]| -> Option<String> {
            host.clone().or_else(|| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
            })
        };
        let extra_headers = |headers: &[(String, String)]| {
            headers.iter().any(|(k, _)| !k.eq_ignore_ascii_case("host"))
        };
        match t {
            Transport::Ws {
                path,
                host,
                headers,
                max_early_data,
                early_data_header,
            } => {
                kv.push("obfs", "websocket", self.d);
                if !path.is_empty() {
                    kv.push("path", path, self.d);
                }
                if let Some(h) = host_of(host, headers) {
                    kv.push("obfsParam", &h, self.d);
                }
                if extra_headers(headers) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("ws-opts.headers"),
                        "only the Host header can be set (obfsParam); other headers dropped",
                    );
                }
                if max_early_data.is_some() || early_data_header.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("ws-opts.max-early-data"),
                        "WebSocket early data has no Shadowrocket key; dropped (connections still work, without 0-RTT)",
                    );
                }
            }
            Transport::HttpUpgrade {
                path,
                host,
                headers,
            } => {
                kv.push("obfs", "httpupgrade", self.d);
                if !path.is_empty() {
                    kv.push("path", path, self.d);
                }
                if let Some(h) = host_of(host, headers) {
                    kv.push("obfsParam", &h, self.d);
                }
                if extra_headers(headers) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("http-upgrade headers"),
                        "only the Host header can be set (obfsParam); other headers dropped",
                    );
                }
            }
            Transport::Grpc { service_name } => {
                kv.push("obfs", "grpc", self.d);
                if !service_name.is_empty() {
                    kv.push("path", service_name, self.d);
                }
            }
            Transport::H2 { hosts, path } => {
                kv.push("obfs", "h2", self.d);
                if !path.is_empty() {
                    kv.push("path", path, self.d);
                }
                if let Some(h) = hosts.first() {
                    kv.push("obfsParam", h, self.d);
                }
                if hosts.len() > 1 {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("h2-opts.host"),
                        "only the first host is written",
                    );
                }
            }
            Transport::Http {
                method,
                paths,
                hosts,
                headers,
            } => {
                kv.push("obfs", "http", self.d);
                if let Some(pth) = paths.first() {
                    kv.push("path", pth, self.d);
                }
                if let Some(h) = hosts.first() {
                    kv.push("obfsParam", h, self.d);
                }
                if method.is_some() || paths.len() > 1 || hosts.len() > 1 || !headers.is_empty() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("http-opts"),
                        "only one path and the Host are written; method, extra paths and headers dropped",
                    );
                }
            }
            Transport::Xhttp {
                path, host, mode, ..
            } => {
                kv.push("obfs", "xhttp", self.d);
                if !path.is_empty() {
                    kv.push("path", path, self.d);
                }
                if let Some(h) = host {
                    kv.push("obfsParam", h, self.d);
                }
                if let Some(m) = mode {
                    kv.push("mode", m, self.d);
                }
                self.d.info(
                    Kind::Approximated,
                    &loc,
                    Some("network"),
                    "XHTTP written as obfs=xhttp; only path, host and mode are carried over",
                );
            }
            Transport::Quic => return Err("the QUIC transport is not supported".into()),
        }
        Ok(())
    }

    // ------------------------------------------------------------ groups

    fn member(&mut self, m: &str, loc: &str) -> Option<String> {
        match m.to_ascii_uppercase().as_str() {
            "DIRECT" => return Some("DIRECT".into()),
            "REJECT" => return Some("REJECT".into()),
            "REJECT-DROP" => return Some("REJECT-DROP".into()),
            "REJECT-TINYGIF" => return Some("REJECT-TINYGIF".into()),
            "REJECT-NO-DROP" => return Some("REJECT-NO-DROP".into()),
            "PASS" | "COMPATIBLE" => {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("proxies"),
                    format!("member {m} removed: Shadowrocket has no such policy"),
                );
                return None;
            }
            _ => {}
        }
        if self.direct_alias.contains(m) {
            return Some("DIRECT".into());
        }
        if self.nodes_ok.contains(m) || self.groups_ok.contains(m) {
            return Some(self.out_name(m));
        }
        self.d.warn(
            Kind::FieldDropped,
            loc,
            Some("proxies"),
            format!("member {m:?} does not exist or was dropped"),
        );
        None
    }

    fn group_line(&mut self, g: &Group) -> String {
        let cfg = self.cfg;
        let loc = group_loc(&g.name);
        if !g.use_providers.is_empty() || g.include_all_providers {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("use"),
                "proxy providers cannot be declared in a Shadowrocket config; add the provider URL as a subscription in the app and reference it from this group (`<subscription name>,use=true`). Provider nodes are not included",
            );
        }
        let members = iosutil::expand_members(g, cfg, self.d);
        let mut out: Vec<String> = Vec::new();
        for m in members {
            if let Some(o) = self.member(&m, &loc)
                && !out.contains(&o)
            {
                out.push(o);
            }
        }
        if out.is_empty() {
            self.d.warn(
                Kind::Approximated,
                &loc,
                None,
                "group has no usable members; DIRECT added so the group is valid",
            );
            out.push("DIRECT".into());
        }
        let kind = match &g.kind {
            GroupKind::Select => "select",
            GroupKind::UrlTest => "url-test",
            GroupKind::Fallback => "fallback",
            GroupKind::LoadBalance { strategy } => {
                if strategy.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("strategy"),
                        "Shadowrocket load-balance has no strategy setting; dropped",
                    );
                }
                "load-balance"
            }
            GroupKind::Relay => unreachable!("relay groups are filtered out"),
            GroupKind::Other(t) => {
                if t.eq_ignore_ascii_case("random") {
                    "random"
                } else {
                    self.d.warn(
                        Kind::Approximated,
                        &loc,
                        Some("type"),
                        format!("unknown group type `{t}`; written as select"),
                    );
                    "select"
                }
            }
        };
        let mut line = format!("{} = {}", self.out_name(&g.name), kind);
        for m in &out {
            line.push(',');
            line.push_str(m);
        }
        if kind != "select" {
            if let Some(u) = &g.url {
                line.push_str(&format!(",url={u}"));
            }
            if let Some(i) = g.interval {
                line.push_str(&format!(",interval={i}"));
            }
            if let Some(t) = g.timeout {
                line.push_str(&format!(",timeout={}", iosutil::timeout_secs(t)));
            }
            if kind == "url-test"
                && let Some(t) = g.tolerance
            {
                line.push_str(&format!(",tolerance={t}"));
            }
        }
        let mut dropped = Vec::new();
        if g.hidden.is_some() {
            dropped.push("hidden".to_string());
        }
        if g.icon.is_some() {
            dropped.push("icon".to_string());
        }
        if kind != "url-test" && g.tolerance.is_some() {
            dropped.push("tolerance".to_string());
        }
        dropped.extend(g.extra.iter().map(|(k, _)| k.clone()));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!(
                    "{}: no Shadowrocket group equivalent; dropped",
                    dropped.join(", ")
                ),
            );
        }
        line
    }

    // ------------------------------------------------------------- rules

    fn target(&self, t: &str) -> Option<String> {
        match t.to_ascii_uppercase().as_str() {
            "DIRECT" => return Some("DIRECT".into()),
            "REJECT" => return Some("REJECT".into()),
            "REJECT-DROP" => return Some("REJECT-DROP".into()),
            "REJECT-TINYGIF" => return Some("REJECT-TINYGIF".into()),
            "REJECT-NO-DROP" => return Some("REJECT-NO-DROP".into()),
            _ => {}
        }
        if t == "PROXY" && !self.names.contains_key(t) {
            return Some("PROXY".into());
        }
        if self.direct_alias.contains(t) {
            return Some("DIRECT".into());
        }
        if self.nodes_ok.contains(t) || self.groups_ok.contains(t) {
            return Some(self.out_name(t));
        }
        None
    }

    fn rule_lines(&mut self, fr: &FlatRule) -> Vec<String> {
        let loc = rule_loc(fr.index, &fr.raw);
        let Some(target) = self.target(&fr.target) else {
            self.d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!(
                    "target {:?} does not exist or was dropped; rule dropped",
                    fr.target
                ),
            );
            return Vec::new();
        };
        if let Matcher::Geoip(c) = &fr.matcher
            && iosutil::is_lan(c)
        {
            self.d.info(
                Kind::Approximated,
                &loc,
                None,
                "GEOIP,LAN expanded into IP-CIDR rules for the private ranges",
            );
        }
        let items = match self.matcher(&fr.matcher, false, &loc) {
            Ok(v) => v,
            Err(e) => {
                self.d
                    .error(Kind::Unsupported, &loc, None, format!("{e}; rule dropped"));
                return Vec::new();
            }
        };
        items
            .into_iter()
            .map(|m| {
                let ip_rule = m.starts_with("IP-CIDR,")
                    || m.starts_with("GEOIP,")
                    || m.starts_with("IP-ASN,")
                    || m.starts_with("RULE-SET,");
                if fr.no_resolve && ip_rule {
                    format!("{m},{target},no-resolve")
                } else {
                    format!("{m},{target}")
                }
            })
            .collect()
    }

    /// `TYPE,value` texts for a matcher. Several items mean "any of them"
    /// (top level: one rule each; nested: wrapped in OR).
    fn matcher(&mut self, m: &Matcher, nested: bool, loc: &str) -> Result<Vec<String>, String> {
        let one = |t: &str, p: &str| Ok(vec![format!("{t},{p}")]);
        match m {
            Matcher::Domain(p) => one("DOMAIN", p),
            Matcher::DomainSuffix(p) => one("DOMAIN-SUFFIX", p),
            Matcher::DomainKeyword(p) => one("DOMAIN-KEYWORD", p),
            Matcher::DomainWildcard(p) => one("DOMAIN-WILDCARD", p),
            Matcher::DomainRegex(_) => Err(
                "Shadowrocket has no DOMAIN-REGEX rule (use DOMAIN-WILDCARD or URL-REGEX)".into(),
            ),
            Matcher::Geosite(p) => match crate::output::rulesets::geosite_blackmatrix7_broad(p) {
                Some(bm) if !nested => {
                    self.d.warn(
                        Kind::Approximated,
                        loc,
                        None,
                        format!("Shadowrocket has no GEOSITE rule; GEOSITE,{p} uses the blackmatrix7 {bm} list, which is curated separately"),
                    );
                    Ok(vec![format!(
                        "RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/{bm}/{bm}.list"
                    )])
                }
                _ => Err(format!(
                    "Shadowrocket has no GEOSITE rule; use a RULE-SET with a Surge-format list for {p:?}"
                )),
            },
            Matcher::Geoip(c) if iosutil::is_lan(c) => Ok(iosutil::LAN_CIDRS
                .iter()
                .map(|c| format!("IP-CIDR,{c}"))
                .collect()),
            Matcher::Geoip(c) => one("GEOIP", &c.to_ascii_uppercase()),
            Matcher::IpCidr(p) => one("IP-CIDR", p),
            Matcher::IpAsn(p) => one("IP-ASN", p.trim_start_matches(['A', 'S', 'a', 's'])),
            Matcher::DstPort(p) => Ok(iosutil::port_items(p)
                .into_iter()
                .map(|x| format!("DST-PORT,{x}"))
                .collect()),
            Matcher::Network(p) => {
                if nested {
                    one("PROTOCOL", &p.to_ascii_uppercase())
                } else {
                    Err("Shadowrocket allows PROTOCOL (NETWORK) only inside AND/OR/NOT; combine it with another condition".into())
                }
            }
            Matcher::RuleSet(name) => self.rule_set(name, nested, loc),
            Matcher::And(v) | Matcher::Or(v) => {
                let op = if matches!(m, Matcher::And(_)) {
                    "AND"
                } else {
                    "OR"
                };
                let mut parts = Vec::new();
                for x in v {
                    parts.push(self.nested(x, loc)?);
                }
                Ok(vec![format!("{op},({})", parts.join(","))])
            }
            Matcher::Not(x) => Ok(vec![format!("NOT,({})", self.nested(x, loc)?)]),
            Matcher::Other(t, p) => match t.to_ascii_uppercase().as_str() {
                "USER-AGENT" => one("USER-AGENT", p),
                "URL-REGEX" => one("URL-REGEX", p),
                "PROTOCOL" if nested => one("PROTOCOL", &p.to_ascii_uppercase()),
                other => Err(format!("rule type {other} has no Shadowrocket equivalent")),
            },
            Matcher::SubRule(..) => Err("nested SUB-RULE inside a logical rule".into()),
            Matcher::Match => Err("MATCH inside a logical rule".into()),
            Matcher::SrcGeoip(_)
            | Matcher::SrcIpCidr(_)
            | Matcher::SrcIpAsn(_)
            | Matcher::SrcPort(_)
            | Matcher::IpSuffix(_)
            | Matcher::InPort(_)
            | Matcher::InType(_)
            | Matcher::InUser(_)
            | Matcher::InName(_)
            | Matcher::ProcessName(_)
            | Matcher::ProcessPath(_)
            | Matcher::ProcessNameRegex(_)
            | Matcher::ProcessPathRegex(_)
            | Matcher::Uid(_)
            | Matcher::Dscp(_) => Err(format!(
                "{} has no Shadowrocket equivalent",
                crate::output::mihomo::matcher_text(m)
                    .unwrap_or_default()
                    .split(',')
                    .next()
                    .unwrap_or("this rule type")
            )),
        }
    }

    /// A sub-condition `(TYPE,value)`; several items become an OR.
    fn nested(&mut self, m: &Matcher, loc: &str) -> Result<String, String> {
        let items = self.matcher(m, true, loc)?;
        if items.len() == 1 {
            Ok(format!("({})", items[0]))
        } else {
            let inner: Vec<String> = items.iter().map(|i| format!("({i})")).collect();
            Ok(format!("(OR,({}))", inner.join(",")))
        }
    }

    fn rule_set(&mut self, name: &str, nested: bool, loc: &str) -> Result<Vec<String>, String> {
        let Some(plan) = self.providers.get(name).cloned() else {
            return Err(format!("rule provider {name:?} does not exist"));
        };
        match plan {
            ProviderPlan::RemoteRuleSet(url) | ProviderPlan::RemoteIpList(url) => {
                if nested {
                    Err("a remote RULE-SET inside a logical rule is not documented for Shadowrocket".into())
                } else {
                    Ok(vec![format!("RULE-SET,{url}")])
                }
            }
            ProviderPlan::Unusable(_) => Err(format!(
                "rule provider {name:?} could not be converted (see its diagnostic)"
            )),
            ProviderPlan::Inline(lines) => {
                let behavior = self
                    .cfg
                    .rule_providers
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.behavior.to_ascii_lowercase())
                    .unwrap_or_default();
                let mut items = Vec::new();
                let mut dropped = 0usize;
                for line in &lines {
                    let line = line.trim().trim_matches('\'').trim_matches('"');
                    if line.is_empty() {
                        continue;
                    }
                    let m = match behavior.as_str() {
                        "domain" => match iosutil::domain_pat(line) {
                            DomainPat::Exact(x) => Matcher::Domain(x),
                            DomainPat::Suffix(x) => Matcher::DomainSuffix(x),
                            DomainPat::Subdomains(x) => Matcher::DomainWildcard(format!("*.{x}")),
                            DomainPat::OneLabel(x) => Matcher::DomainWildcard(x),
                            DomainPat::Reference(_) => {
                                dropped += 1;
                                continue;
                            }
                        },
                        "ipcidr" => Matcher::IpCidr(line.to_string()),
                        _ => match iosutil::payload_matcher(line) {
                            Some(m) => m,
                            None => {
                                dropped += 1;
                                continue;
                            }
                        },
                    };
                    match self.matcher(&m, nested, loc) {
                        Ok(v) => items.extend(v),
                        Err(_) => dropped += 1,
                    }
                }
                if dropped > 0 && self.inline_reported.insert(name.to_string()) {
                    self.d.warn(
                        Kind::FieldDropped,
                        format!("rule-provider {name:?}"),
                        None,
                        format!(
                            "{dropped} of {} entries have no Shadowrocket equivalent and were dropped",
                            lines.len()
                        ),
                    );
                }
                if items.is_empty() {
                    return Err(format!("rule provider {name:?} has no convertible entries"));
                }
                Ok(items)
            }
        }
    }

    // ----------------------------------------------------------- general

    fn general_lines(&mut self) -> Vec<String> {
        let cfg = self.cfg;
        let mut out = vec![
            format!("skip-proxy = {SKIP_PROXY}"),
            format!("tun-excluded-routes = {TUN_EXCLUDED}"),
        ];
        let ipv6 = cfg
            .general
            .ipv6
            .or(cfg.dns.as_ref().and_then(|d| d.ipv6))
            .unwrap_or(false);
        let mut dns_server: Vec<String> = Vec::new();
        if let Some(dns) = cfg.dns.as_ref().filter(|d| d.enable) {
            dns_server = self.dns_list(&dns.nameserver, "nameserver");
            if dns_server.is_empty() && !dns.default_nameserver.is_empty() {
                dns_server = self.dns_list(&dns.default_nameserver, "default-nameserver");
            } else if !dns.default_nameserver.is_empty() {
                self.d.info(
                    Kind::FieldDropped,
                    "dns",
                    Some("default-nameserver"),
                    "Shadowrocket resolves encrypted DNS hostnames itself; default-nameserver dropped",
                );
            }
            let fb = self.dns_list(&dns.fallback, "fallback");
            if !fb.is_empty() {
                self.d.info(
                    Kind::Approximated,
                    "dns",
                    Some("fallback"),
                    "written as fallback-dns-server, which Shadowrocket uses when dns-server fails or takes over 2 s (not mihomo's poisoning-based fallback)",
                );
                out.push(format!("fallback-dns-server = {}", fb.join(",")));
            } else {
                out.push("fallback-dns-server = system".into());
            }
            let direct = self.dns_list(&dns.direct_nameserver, "direct-nameserver");
            if !direct.is_empty() {
                out.push(format!("direct-dns-server = {}", direct.join(",")));
            }
            let pdns = self.dns_list(&dns.proxy_server_nameserver, "proxy-server-nameserver");
            if !pdns.is_empty() {
                out.push(format!("proxy-dns-server = {}", pdns.join(",")));
            }
            let mut always_real = Vec::new();
            let mut skipped = Vec::new();
            for f in &dns.fake_ip_filter {
                let pat = iosutil::domain_pat(f);
                let globs = iosutil::domain_globs(&pat);
                if globs.is_empty() {
                    skipped.push(f.clone());
                }
                always_real.extend(globs);
            }
            if !always_real.is_empty() {
                out.push(format!("always-real-ip = {}", always_real.join(",")));
            }
            if !skipped.is_empty() {
                self.d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some("fake-ip-filter"),
                    format!(
                        "{} cannot be written as always-real-ip domains; dropped",
                        skipped.join(", ")
                    ),
                );
            }
            if dns.fake_ip_filter_mode.as_deref() == Some("whitelist") {
                self.d.warn(
                    Kind::Approximated,
                    "dns",
                    Some("fake-ip-filter-mode"),
                    "whitelist mode has no Shadowrocket equivalent; the list is used as always-real-ip (blacklist) entries",
                );
            }
            let mut dropped = Vec::new();
            if dns.enhanced_mode.is_some() {
                dropped.push("enhanced-mode");
            }
            if dns.fake_ip_range.is_some() || dns.fake_ip_range6.is_some() {
                dropped.push("fake-ip-range");
            }
            if dns.listen.is_some() {
                dropped.push("listen");
            }
            if dns.respect_rules.is_some() {
                dropped.push("respect-rules");
            }
            if dns.use_hosts.is_some() || dns.use_system_hosts.is_some() {
                dropped.push("use-hosts");
            }
            if dns.prefer_h3.is_some() {
                dropped.push("prefer-h3");
            }
            if !dropped.is_empty() || !dns.extra.is_empty() {
                let mut all: Vec<String> = dropped.iter().map(|s| s.to_string()).collect();
                all.extend(dns.extra.iter().map(|(k, _)| k.clone()));
                self.d.info(
                    Kind::FieldDropped,
                    "dns",
                    None,
                    format!(
                        "Shadowrocket manages fake-IP and its DNS listener itself; {} dropped",
                        all.join(", ")
                    ),
                );
            }
        }
        if dns_server.is_empty() {
            dns_server.push("system".into());
        }
        out.insert(2, format!("dns-server = {}", dns_server.join(",")));
        out.push(format!("ipv6 = {ipv6}"));
        if cfg.dns.as_ref().is_some_and(|d| d.ipv6 == Some(false)) && ipv6 {
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("ipv6"),
                "Shadowrocket has one IPv6 switch; ipv6 = true is used",
            );
        }
        self.report_general();
        out
    }

    fn report_general(&mut self) {
        let g = &self.cfg.general;
        let mut dropped = Vec::new();
        for (k, set) in [
            ("mixed-port", g.mixed_port.is_some()),
            ("port", g.http_port.is_some()),
            ("socks-port", g.socks_port.is_some()),
            ("redir-port", g.redir_port.is_some()),
            ("tproxy-port", g.tproxy_port.is_some()),
            ("allow-lan", g.allow_lan.is_some()),
            ("bind-address", g.bind_address.is_some()),
            ("log-level", g.log_level.is_some()),
            ("external-controller", g.external_controller.is_some()),
            ("secret", g.secret.is_some()),
            ("find-process-mode", g.find_process_mode.is_some()),
            ("interface-name", g.interface_name.is_some()),
            ("routing-mark", g.routing_mark.is_some()),
            ("tun", self.cfg.tun.is_some()),
        ] {
            if set {
                dropped.push(k.to_string());
            }
        }
        dropped.extend(self.cfg.extra.iter().map(|(k, _)| k.clone()));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "general",
                None,
                format!(
                    "Shadowrocket runs its own TUN and listeners; {} dropped",
                    dropped.join(", ")
                ),
            );
        }
        if let Some(m) = &g.mode
            && !m.eq_ignore_ascii_case("rule")
        {
            self.d.warn(
                Kind::Approximated,
                "general",
                Some("mode"),
                format!("mode {m:?} is chosen in Shadowrocket's UI (全局路由); rules are written as for rule mode"),
            );
        }
        if !self.cfg.proxy_providers.is_empty() {
            let names: Vec<&str> = self
                .cfg
                .proxy_providers
                .iter()
                .map(|(k, _)| k.as_str())
                .collect();
            self.d.warn(
                Kind::Unsupported,
                "proxy-providers",
                None,
                format!(
                    "{} cannot be declared in a Shadowrocket config; add each provider URL as a subscription in the app ({})",
                    names.join(", "),
                    crate::proxy_providers::FETCH_HINT
                ),
            );
        }
    }

    /// mihomo DNS server strings to Shadowrocket ones.
    fn dns_list(&mut self, list: &[String], field: &str) -> Vec<String> {
        let mut out = Vec::new();
        for s in list {
            match self.dns_server(s) {
                Ok(v) => {
                    if !out.contains(&v) {
                        out.push(v)
                    }
                }
                Err(e) => self.d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some(field),
                    format!("{s:?}: {e}; dropped"),
                ),
            }
        }
        out
    }

    fn dns_server(&mut self, s: &str) -> Result<String, String> {
        let s = s.trim();
        let (base, frag) = match s.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (s, None),
        };
        let lower = base.to_ascii_lowercase();
        let mut v = if lower == "system"
            || lower.starts_with("system://")
            || lower.starts_with("dhcp://")
        {
            "system".to_string()
        } else if let Some(x) = lower.strip_prefix("udp://") {
            x.to_string()
        } else if lower.starts_with("tcp://") {
            return Err("DNS over TCP is not supported by Shadowrocket".into());
        } else if lower.starts_with("https://")
            || lower.starts_with("tls://")
            || lower.starts_with("quic://")
            || lower.starts_with("h3://")
        {
            base.to_string()
        } else if lower.contains("://") {
            return Err("unsupported DNS scheme".into());
        } else {
            base.to_string()
        };
        if let Some(f) = frag {
            let mut proxy = None;
            for part in f.split('&') {
                match part.split_once('=') {
                    Some(("h3", "true")) if v.starts_with("https://") => {
                        v = v.replacen("https://", "h3://", 1);
                    }
                    Some(_) => {}
                    None if part.eq_ignore_ascii_case("DIRECT") || part.is_empty() => {}
                    None => proxy = Some(part.to_string()),
                }
            }
            if let Some(p) = proxy {
                match self.target(&p) {
                    Some(t) if t != "DIRECT" => {
                        let enc = percent_encoding::utf8_percent_encode(
                            &t,
                            percent_encoding::NON_ALPHANUMERIC,
                        );
                        v = format!("{v}#proxy={enc}");
                    }
                    _ => self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        None,
                        format!("{s:?}: DNS detour {p:?} does not exist; queried directly"),
                    ),
                }
            }
        }
        Ok(v)
    }

    // ------------------------------------------------------------- hosts

    fn host_lines(&mut self) -> Vec<String> {
        let cfg = self.cfg;
        let mut out = Vec::new();
        let mut one_label = false;
        for (k, vals) in &cfg.hosts {
            let Some(first) = vals.first() else { continue };
            let globs = iosutil::domain_globs(&iosutil::domain_pat(k));
            if matches!(iosutil::domain_pat(k), DomainPat::OneLabel(_)) {
                one_label = true;
            }
            if vals.len() > 1 {
                self.d.info(
                    Kind::FieldDropped,
                    format!("hosts {k:?}"),
                    None,
                    format!("Shadowrocket maps a host to one value; {first} is used"),
                );
            }
            for g in globs {
                out.push(format!("{g} = {first}"));
            }
        }
        if let Some(dns) = cfg.dns.as_ref().filter(|d| d.enable) {
            for (pat, servers) in &dns.nameserver_policy {
                let p = iosutil::domain_pat(pat);
                let globs = iosutil::domain_globs(&p);
                if globs.is_empty() {
                    self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver-policy"),
                        format!("{pat:?}: Shadowrocket can assign DNS servers to domain patterns only; dropped"),
                    );
                    continue;
                }
                if matches!(p, DomainPat::OneLabel(_)) {
                    one_label = true;
                }
                let list = self.dns_list(servers, "nameserver-policy");
                let Some(first) = list.first() else { continue };
                if list.len() > 1 {
                    self.d.info(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver-policy"),
                        format!(
                            "{pat:?}: Shadowrocket takes one server per domain; {first} is used"
                        ),
                    );
                }
                for g in globs {
                    out.push(format!("{g} = server:{first}"));
                }
            }
        }
        if one_label {
            self.d.info(
                Kind::Approximated,
                "hosts",
                None,
                "mihomo `*` matches one label; Shadowrocket's `*` may match several",
            );
        }
        out
    }
}

/// `key=value` parameters, quoting values that contain a comma.
struct Params {
    loc: String,
    items: Vec<String>,
}

impl Params {
    fn new(loc: String) -> Self {
        Params {
            loc,
            items: Vec::new(),
        }
    }
    fn quote(&self, key: &str, v: &str, d: &mut Diagnostics) -> String {
        if v.contains(',') || v.starts_with(' ') || v.ends_with(' ') {
            d.warn(
                Kind::Approximated,
                &self.loc,
                Some(key),
                "the value contains a comma or edge spaces; written in double quotes (Surge syntax), which Shadowrocket's manual does not document",
            );
            format!("\"{v}\"")
        } else {
            v.to_string()
        }
    }
    fn push(&mut self, k: &str, v: &str, d: &mut Diagnostics) {
        let q = self.quote(k, v, d);
        self.items.push(format!("{k}={q}"));
    }
}
