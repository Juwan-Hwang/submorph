//! One node, as sources of different formats write it.
//!
//! A provider that picks the format by User-Agent answers mihomo with YAML
//! and sing-box with JSON. Both describe the same servers, but rarely with
//! every setting equal: each format has its own defaults, and each can carry
//! fields the other cannot. When the two are merged (see [`crate::merge`])
//! they must stay one node, and each target should get the form written for
//! it.
//!
//! - [`identity`]: what makes two nodes the same endpoint: the protocol, the
//!   server and port, the credentials, and the transport path or service
//!   that selects the inbound on the server.
//! - [`absorb`]: adds another source's form of a node to it. A setting that
//!   one form leaves unset is filled in from the other; settings both set
//!   differently make the other form a variant of the node, filed under its
//!   source's format family ([`SourceFormat::family`]).
//! - [`resolve`]: picks, for a target, the form read from the format the
//!   target itself uses, else the node's own form.
//!
//! Formats that carry vendor keys keep the other forms across a round trip:
//! mihomo YAML writes them under `x-variants` (the family's id to a JSON
//! merge patch, RFC 7396, over the node's own mapping) and names the family
//! of the node's own form under `x-origin` when it is not the file's. The
//! Clash and sing-box readers accept both keys ([`read`]); sing-box itself
//! rejects unknown keys, so the sing-box target never writes them.

use std::borrow::Cow;

use crate::diag::{Diagnostics, Kind, proxy_loc};
use crate::model::{
    Config, Dial, EchOpts, Protocol, Proxy, Reality, SourceFormat, SsPlugin, Tls, Transport,
    Variants, WireGuard,
};
use crate::value::{Map, Value};

/// What makes two nodes the same endpoint. Nodes without a remote endpoint
/// (`direct`) or of a type the IR does not model have none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identity {
    kind: String,
    server: String,
    port: u16,
    credentials: Vec<String>,
    /// Transport name and the path or service name the server routes by.
    route: Option<(&'static str, String)>,
}

/// The endpoint `p` connects to (see [`Identity`]).
pub fn identity(p: &Proxy) -> Option<Identity> {
    let s = |v: &Option<String>| v.clone().unwrap_or_default();
    let credentials = match &p.protocol {
        Protocol::Shadowsocks {
            cipher, password, ..
        }
        | Protocol::ShadowsocksR {
            cipher, password, ..
        } => vec![cipher.to_ascii_lowercase(), password.clone()],
        Protocol::Vmess { uuid, .. } | Protocol::Vless { uuid, .. } => {
            vec![uuid.to_ascii_lowercase()]
        }
        Protocol::Trojan { password }
        | Protocol::Hysteria2 { password, .. }
        | Protocol::AnyTls { password, .. } => vec![password.clone()],
        Protocol::Hysteria { auth, .. } => vec![s(auth)],
        Protocol::Tuic {
            uuid,
            password,
            token,
            ..
        } => vec![s(uuid).to_ascii_lowercase(), s(password), s(token)],
        Protocol::Naive {
            username, password, ..
        }
        | Protocol::Socks5 {
            user: username,
            password,
        }
        | Protocol::Http {
            user: username,
            password,
            ..
        } => vec![s(username), s(password)],
        Protocol::WireGuard(w) => vec![w.private_key.clone(), w.public_key.clone()],
        Protocol::Ssh {
            user,
            password,
            private_key,
            ..
        } => vec![user.clone(), s(password), s(private_key)],
        Protocol::Snell { psk, .. } => vec![psk.clone()],
        Protocol::Mieru { user, password, .. } => vec![user.clone(), password.clone()],
        Protocol::Direct | Protocol::Other { .. } => return None,
    };
    let path = |p: &str| {
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    };
    let route = p.transport.as_ref().map(|t| {
        let key = match t {
            Transport::Ws { path: x, .. }
            | Transport::HttpUpgrade { path: x, .. }
            | Transport::H2 { path: x, .. }
            | Transport::Xhttp { path: x, .. } => path(x),
            Transport::Grpc { service_name } => service_name.clone(),
            Transport::Http { .. } | Transport::Quic => String::new(),
        };
        (t.name(), key)
    });
    Some(Identity {
        kind: p.protocol.clash_type().to_string(),
        server: p.server.to_ascii_lowercase(),
        port: p.port,
        credentials,
        route,
    })
}

/// What folding one form of a node into another found, by field path
/// (`tls.sni`, `protocol.flow`).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Folded {
    /// Settings the form left unset and took from the other.
    pub filled: Vec<String>,
    /// Settings both forms set, to different values; the form kept its own.
    pub conflicts: Vec<String>,
}

fn join(at: &str, field: &str) -> String {
    if at.is_empty() {
        field.to_string()
    } else {
        format!("{at}.{field}")
    }
}

/// Filling one form of a node from another.
trait Fold {
    /// Takes from `other` what `self` leaves unset; a value both set
    /// differently is recorded as a conflict at `at`, and `self` keeps its own.
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded);
}

impl Fold for String {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        if self.is_empty() {
            if !other.is_empty() {
                other.clone_into(self);
                r.filled.push(at.to_string());
            }
        } else if !other.is_empty() && self != other {
            r.conflicts.push(at.to_string());
        }
    }
}

macro_rules! fold_by_eq {
    ($($t:ty),*) => {$(
        impl Fold for $t {
            fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
                if self != other {
                    r.conflicts.push(at.to_string());
                }
            }
        }
    )*};
}
fold_by_eq!(bool, u8, u16, u32, u64);

impl<T: Fold + Clone> Fold for Option<T> {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        match (self.as_mut(), other) {
            (_, None) => {}
            (None, Some(o)) => {
                *self = Some(o.clone());
                r.filled.push(at.to_string());
            }
            (Some(s), Some(o)) => s.fold(o, at, r),
        }
    }
}

/// A list is one setting: an empty one is unset.
impl<T: PartialEq + Clone> Fold for Vec<T> {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        if self.is_empty() {
            if !other.is_empty() {
                other.clone_into(self);
                r.filled.push(at.to_string());
            }
        } else if !other.is_empty() && self != other {
            r.conflicts.push(at.to_string());
        }
    }
}

impl Fold for Value {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        match (&mut *self, other) {
            (_, Value::Null) => {}
            (Value::Null, o) => {
                *self = o.clone();
                r.filled.push(at.to_string());
            }
            (Value::Map(m), Value::Map(o)) => fold_map(m, o, at, r),
            (s, o) if !s.same_data(o) => r.conflicts.push(at.to_string()),
            _ => {}
        }
    }
}

/// Unmodelled keys, each a setting of its own.
fn fold_map(m: &mut Map, other: &Map, at: &str, r: &mut Folded) {
    for (k, v) in other {
        match m.iter_mut().find(|(x, _)| x == k) {
            Some((_, mine)) => mine.fold(v, &join(at, k), r),
            None => {
                m.push((k.clone(), v.clone()));
                r.filled.push(join(at, k));
            }
        }
    }
}

/// Folds every field of a struct. The destructuring names every field, so a
/// field added to the struct cannot be left out.
macro_rules! fold_struct {
    ($self:ident, $other:ident, $at:ident, $r:ident, $S:ident { $($f:ident),* $(,)? }) => {{
        let $S { $($f),* } = $self;
        $( $f.fold(&$other.$f, &join($at, stringify!($f)), $r); )*
    }};
}

/// Folds an enum: two different variants conflict as a whole; the fields of
/// two equal ones are folded one by one. Each variant with fields lists all
/// of them, so a field added to one cannot be left out.
macro_rules! fold_enum {
    ($self:ident, $other:ident, $at:ident, $r:ident, $E:ident;
     $( $V:ident { $($f:ident),* $(,)? } ),* $(,)?;
     $( $p:pat => $e:expr ),* $(,)?) => {{
        if std::mem::discriminant(&*$self) != std::mem::discriminant($other) {
            $r.conflicts.push($at.to_string());
            return;
        }
        match $self {
            $( $E::$V { $($f),* } => { $( {
                let theirs = match $other {
                    $E::$V { $f, .. } => $f,
                    _ => unreachable!("same variant"),
                };
                $f.fold(theirs, &join($at, stringify!($f)), $r);
            } )* } )*
            $( $p => $e, )*
        }
    }};
}

impl Fold for Protocol {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_enum!(self, other, at, r, Protocol;
            Shadowsocks { cipher, password, plugin, udp_over_tcp, udp_over_tcp_version },
            ShadowsocksR { cipher, password, obfs, obfs_param, protocol, protocol_param },
            Vmess { uuid, alter_id, security, global_padding, authenticated_length, packet_encoding },
            Vless { uuid, flow, packet_encoding, encryption },
            Trojan { password },
            Hysteria { auth, up, down, obfs, protocol, ports, recv_window_conn, recv_window, disable_mtu_discovery },
            Hysteria2 { password, ports, hop_interval, obfs, obfs_password, up, down },
            Tuic { uuid, password, token, congestion_control, udp_relay_mode, zero_rtt, heartbeat },
            AnyTls { password, idle_session_check_interval, idle_session_timeout, min_idle_session },
            Naive { username, password, extra_headers, insecure_concurrency, quic, quic_congestion_control, udp_over_tcp, udp_over_tcp_version },
            Ssh { user, password, private_key, private_key_passphrase, host_key, host_key_algorithms },
            Socks5 { user, password },
            Http { user, password, headers },
            Snell { psk, version, obfs_mode, obfs_host },
            Mieru { user, password, transport, port_range, multiplexing },
            Other { kind };
            Protocol::WireGuard(w) => {
                if let Protocol::WireGuard(o) = other {
                    w.fold(o, &join(at, "wireguard"), r);
                }
            },
            Protocol::Direct => {},
        )
    }
}

impl Fold for SsPlugin {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_enum!(self, other, at, r, SsPlugin;
            Obfs { mode, host },
            V2ray { mode, tls, host, path, mux, skip_cert_verify },
            ShadowTls { host, password, version },
            Other { name, opts };
        )
    }
}

impl Fold for Transport {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_enum!(self, other, at, r, Transport;
            Ws { path, host, headers, max_early_data, early_data_header },
            HttpUpgrade { path, host, headers },
            Grpc { service_name },
            H2 { hosts, path },
            Http { method, paths, hosts, headers },
            Xhttp { path, host, mode, raw };
            Transport::Quic => {},
        )
    }
}

impl Fold for WireGuard {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_struct!(
            self,
            other,
            at,
            r,
            WireGuard {
                private_key,
                public_key,
                pre_shared_key,
                ip,
                ipv6,
                allowed_ips,
                reserved,
                mtu,
                keepalive,
                extra_peers,
            }
        )
    }
}

impl Fold for Tls {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_struct!(
            self,
            other,
            at,
            r,
            Tls {
                enabled,
                sni,
                insecure,
                alpn,
                utls,
                cert_fingerprint,
                reality,
                ech,
                client_cert,
                client_key,
                certificate,
            }
        )
    }
}

impl Fold for Reality {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_struct!(
            self,
            other,
            at,
            r,
            Reality {
                public_key,
                short_id
            }
        )
    }
}

impl Fold for EchOpts {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_struct!(self, other, at, r, EchOpts { enable, config })
    }
}

impl Fold for Dial {
    fn fold(&mut self, other: &Self, at: &str, r: &mut Folded) {
        fold_struct!(
            self,
            other,
            at,
            r,
            Dial {
                interface,
                routing_mark,
                tfo,
                mptcp,
                ip_version,
                detour,
            }
        )
    }
}

/// Folds the settings of `other` into `p`. The name and the variants are not
/// settings; the chain (`dial.detour`) is, and callers align it first.
fn fold(p: &mut Proxy, other: &Proxy) -> Folded {
    let mut r = Folded::default();
    let Proxy {
        name: _,
        server,
        port,
        protocol,
        transport,
        tls,
        udp,
        dial,
        extra,
        variants: _,
    } = p;
    let r_ = &mut r;
    // host names are case-insensitive
    if !server.eq_ignore_ascii_case(&other.server) {
        server.fold(&other.server, "server", r_);
    }
    port.fold(&other.port, "port", r_);
    protocol.fold(&other.protocol, "", r_);
    transport.fold(&other.transport, "transport", r_);
    tls.fold(&other.tls, "tls", r_);
    udp.fold(&other.udp, "udp", r_);
    dial.fold(&other.dial, "", r_);
    fold_map(extra, &other.extra, "", r_);
    r
}

/// The settings two forms of a node set differently.
pub fn differences(a: &Proxy, b: &Proxy) -> Vec<String> {
    fold(&mut a.clone(), b).conflicts
}

/// The forms of `p`, each with the format family it was read from; `own`
/// is the family of the config `p` is in, for a node with no variants.
pub fn forms(p: &Proxy, own: SourceFormat) -> Vec<(SourceFormat, Proxy)> {
    let mut first = p.clone();
    let Some(v) = first.variants.take() else {
        return vec![(own.family(), first)];
    };
    let mut out = vec![(v.origin, first)];
    for (f, mut q) in v.others {
        q.name.clone_from(&p.name);
        q.dial.detour.clone_from(&p.dial.detour);
        out.push((f, q));
    }
    out
}

/// The family `p`'s own fields came from, `own` being its config's.
pub fn origin(p: &Proxy, own: SourceFormat) -> SourceFormat {
    p.variants.as_ref().map_or(own.family(), |v| v.origin)
}

/// What [`absorb`] did with a form.
#[derive(Debug, Clone, PartialEq)]
pub enum Absorbed {
    /// Nothing new: the node already had every setting of the form.
    Same,
    /// The form only filled in settings the node left unset.
    Filled(Vec<String>),
    /// The form differs in these settings; it is kept as the node's variant
    /// for its format family. `filled` as for [`Absorbed::Filled`].
    Variant {
        differs: Vec<String>,
        filled: Vec<String>,
    },
    /// The node already has a form from this family, which sets these
    /// settings differently; it was kept, and the form's values were not used.
    Conflict(Vec<String>),
}

/// Adds `form`, read from a source of family `from`, to `node`, the same
/// endpoint (see [`identity`]) with its chain already aligned. `own` is the
/// family of the config `node` is in.
pub fn absorb(node: &mut Proxy, own: SourceFormat, form: &Proxy, from: SourceFormat) -> Absorbed {
    let from = from.family();
    let mut form = form.clone();
    form.name.clone_from(&node.name);
    form.variants = None;
    // the same host, however it is spelled
    form.server.clone_from(&node.server);
    let mut v = node.variants.take().map_or_else(
        || Variants {
            origin: own.family(),
            others: Vec::new(),
        },
        |b| *b,
    );
    let result = if v.origin == from {
        let r = fold(node, &form);
        for (_, o) in &mut v.others {
            fold(o, &form);
        }
        if r.conflicts.is_empty() {
            filled(r.filled)
        } else {
            Absorbed::Conflict(r.conflicts)
        }
    } else if let Some(i) = v.others.iter().position(|(f, _)| *f == from) {
        let r = fold(&mut v.others[i].1, &form);
        let mine = fold(node, &form);
        if r.conflicts.is_empty() {
            filled(mine.filled)
        } else {
            Absorbed::Conflict(r.conflicts)
        }
    } else {
        let r = fold(node, &form);
        for (_, o) in &mut v.others {
            fold(o, &form);
        }
        if r.conflicts.is_empty() {
            filled(r.filled)
        } else {
            fold(&mut form, node);
            v.others.push((from, form));
            Absorbed::Variant {
                differs: r.conflicts,
                filled: r.filled,
            }
        }
    };
    // a form that folding made equal to the node's own adds nothing
    v.others.retain(|(_, o)| !differences(node, o).is_empty());
    if !v.others.is_empty() {
        node.variants = Some(Box::new(v));
    }
    result
}

fn filled(f: Vec<String>) -> Absorbed {
    if f.is_empty() {
        Absorbed::Same
    } else {
        Absorbed::Filled(f)
    }
}

/// The config with each node in the form that suits a target: the one read
/// from the first family of `prefer` the node has a form from, else its own.
/// With `keep` the other forms stay as variants (for outputs that write
/// them); otherwise they are dropped. Each node with variants gets a note of
/// the form used.
pub fn resolve<'c>(
    cfg: &'c Config,
    prefer: &[SourceFormat],
    keep: bool,
    d: &mut Diagnostics,
) -> Cow<'c, Config> {
    if cfg.proxies.iter().all(|p| p.variants.is_none()) {
        return Cow::Borrowed(cfg);
    }
    let mut cfg = cfg.clone();
    for p in &mut cfg.proxies {
        if p.variants.is_none() {
            continue;
        }
        let mut forms = forms(p, cfg.source);
        if forms.len() < 2 {
            if !keep {
                p.variants = None;
            }
            continue;
        }
        let chosen = prefer
            .iter()
            .find_map(|f| forms.iter().position(|(g, _)| *g == f.family()));
        let i = chosen.unwrap_or(0);
        let differs: Vec<String> = {
            let mut all = Vec::new();
            for (j, (_, q)) in forms.iter().enumerate() {
                if j != i {
                    for x in differences(&forms[i].1, q) {
                        if !all.contains(&x) {
                            all.push(x);
                        }
                    }
                }
            }
            all
        };
        let (family, mut node) = forms.remove(i);
        let others: Vec<&str> = forms.iter().map(|(f, _)| f.id()).collect();
        let how = match chosen {
            Some(_) => format!(
                "wrote its {} form, the one written for this target",
                family.id()
            ),
            None => format!(
                "none was read from this target's format, so its own {} form was written",
                family.id()
            ),
        };
        let kept = if keep {
            format!(
                "; the {} form(s) are kept under `x-variants`",
                others.join(", ")
            )
        } else {
            String::new()
        };
        d.info(
            Kind::Repaired,
            proxy_loc(&p.name),
            None,
            format!(
                "sources of different formats ({}, {}) wrote this node differently ({}); {how}{kept}",
                family.id(),
                others.join(", "),
                differs.join(", ")
            ),
        );
        node.variants = keep.then(|| {
            Box::new(Variants {
                origin: family,
                others: forms,
            })
        });
        *p = node;
    }
    Cow::Owned(cfg)
}

/// A JSON merge patch (RFC 7396) that turns `from` into `to`.
pub fn diff(from: &Map, to: &Map) -> Map {
    let mut patch: Map = Vec::new();
    for (k, v) in to {
        match crate::value::get(from, k) {
            Some(old) if old.same_data(v) => {}
            Some(Value::Map(old)) if matches!(v, Value::Map(_)) => {
                let Value::Map(new) = v else { unreachable!() };
                patch.push((k.clone(), Value::Map(diff(old, new))));
            }
            _ => patch.push((k.clone(), v.clone())),
        }
    }
    for (k, _) in from {
        if crate::value::get(to, k).is_none() {
            patch.push((k.clone(), Value::Null));
        }
    }
    patch
}

/// Applies a JSON merge patch (RFC 7396) to `base`.
pub fn apply(base: &Map, patch: &Map) -> Map {
    let mut out = base.clone();
    for (k, v) in patch {
        match v {
            Value::Null => out.retain(|(x, _)| x != k),
            Value::Map(p) => {
                let inner = match crate::value::get(&out, k) {
                    Some(Value::Map(m)) => apply(m, p),
                    _ => apply(&Vec::new(), p),
                };
                crate::value::set(&mut out, k, Value::Map(inner));
            }
            other => crate::value::set(&mut out, k, other.clone()),
        }
    }
    out
}

/// The variant keys of a node mapping: `x-origin` and `x-variants`, taken
/// out of `m` by [`take_keys`].
pub struct Keys {
    origin: Option<Value>,
    variants: Option<Value>,
}

impl Keys {
    /// Neither key was there.
    pub fn is_empty(&self) -> bool {
        self.origin.is_none() && self.variants.is_none()
    }
}

/// Takes `x-origin` and `x-variants` out of a node mapping.
pub fn take_keys(m: &mut Map) -> Keys {
    Keys {
        origin: crate::value::take(m, "x-origin"),
        variants: crate::value::take(m, "x-variants"),
    }
}

/// Reads the variants of the node `name`, whose mapping (without the variant
/// keys) is `base`, in a file of family `file`. `parse` reads one patched
/// mapping as a node. Unreadable entries are reported and skipped.
pub fn read(
    keys: Keys,
    name: &str,
    base: &Map,
    file: SourceFormat,
    d: &mut Diagnostics,
    mut parse: impl FnMut(Map) -> Result<Proxy, String>,
) -> Option<Box<Variants>> {
    let loc = proxy_loc(name);
    let origin = match keys.origin.as_ref().map(Value::as_string) {
        None => file.family(),
        Some(id) => match id.as_deref().and_then(SourceFormat::from_id) {
            Some(f) => f,
            None => {
                d.warn(
                    Kind::Invalid,
                    &loc,
                    Some("x-origin"),
                    format!("not a format family ({}); ignored", ids()),
                );
                file.family()
            }
        },
    };
    let mut others: Vec<(SourceFormat, Proxy)> = Vec::new();
    match keys.variants {
        None | Some(Value::Null) => {}
        Some(Value::Map(m)) => {
            for (id, patch) in m {
                let field = format!("x-variants.{id}");
                let bad = |d: &mut Diagnostics, why: String| {
                    d.warn(Kind::Invalid, &loc, Some(&field), format!("{why}; ignored"));
                };
                let Some(f) = SourceFormat::from_id(&id) else {
                    bad(d, format!("{id:?} is not a format family ({})", ids()));
                    continue;
                };
                if f == origin || others.iter().any(|(g, _)| *g == f) {
                    bad(d, format!("the node already has its {id} form"));
                    continue;
                }
                let Value::Map(patch) = patch else {
                    bad(d, "not a mapping of the settings that differ".into());
                    continue;
                };
                match parse(apply(base, &patch)) {
                    Ok(p) => others.push((f, p)),
                    Err(e) => bad(d, e),
                }
            }
        }
        Some(_) => d.warn(
            Kind::Invalid,
            &loc,
            Some("x-variants"),
            "not a mapping of format families to settings; ignored",
        ),
    }
    (!others.is_empty()).then(|| Box::new(Variants { origin, others }))
}

fn ids() -> String {
    let mut v: Vec<&str> = SourceFormat::ALL.iter().map(|f| f.id()).collect();
    v.dedup();
    v.join(", ")
}

/// Writes `node`'s variants into its mapping `m` (in a file of family
/// `file`) as `x-origin` and `x-variants`, each other form a patch over `m`.
/// `map` writes one form as a mapping.
pub fn write(node: &Proxy, m: &mut Map, file: SourceFormat, map: impl Fn(&Proxy) -> Map) {
    let Some(v) = &node.variants else { return };
    let mut patches: Map = Vec::new();
    for (f, q) in &v.others {
        let mut q = q.clone();
        q.name.clone_from(&node.name);
        q.dial.detour.clone_from(&node.dial.detour);
        q.variants = None;
        let patch = diff(m, &map(&q));
        if !patch.is_empty() {
            patches.push((f.id().to_string(), Value::Map(patch)));
        }
    }
    if v.origin != file.family() {
        m.push(("x-origin".into(), Value::str(v.origin.id())));
    }
    if !patches.is_empty() {
        m.push(("x-variants".into(), Value::Map(patches)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{ParseOptions, parse};

    fn node(s: &str) -> (Proxy, SourceFormat) {
        let (c, _) = parse(s, &ParseOptions::default()).unwrap();
        (c.proxies[0].clone(), c.source)
    }

    #[test]
    fn identity_ignores_settings_but_not_credentials_or_route() {
        let (a, _) = node("vless://u@a.example.com:443?type=ws&path=%2Fx&sni=a.example.com#A");
        let (b, _) =
            node("vless://U@A.example.com:443?type=ws&path=%2Fx&sni=b.example.com&fp=chrome#B");
        let (c, _) = node("vless://u@a.example.com:443?type=ws&path=%2Fy#C");
        let (e, _) = node("vless://other@a.example.com:443?type=ws&path=%2Fx#E");
        assert_eq!(identity(&a), identity(&b));
        assert_ne!(identity(&a), identity(&c));
        assert_ne!(identity(&a), identity(&e));
    }

    #[test]
    fn absorbing_fills_unset_settings_and_files_conflicts_by_family() {
        let (mut a, fa) = node(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p, sni: a.example.com}\n",
        );
        let (b, fb) = node(
            r#"{"outbounds":[{"type":"trojan","tag":"B","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"b.example.com","alpn":["h2"]}}]}"#,
        );
        let r = absorb(&mut a, fa, &b, fb);
        assert_eq!(
            r,
            Absorbed::Variant {
                differs: vec!["tls.sni".into()],
                filled: vec!["tls.alpn".into()]
            }
        );
        assert_eq!(a.tls.as_ref().unwrap().alpn, ["h2"]);
        let v = a.variants.as_ref().unwrap();
        assert_eq!(v.origin, SourceFormat::ClashYaml);
        assert_eq!(v.others[0].0, SourceFormat::SingBox);
        assert_eq!(
            v.others[0].1.tls.as_ref().unwrap().sni.as_deref(),
            Some("b.example.com")
        );
        // a second form of the same family that disagrees is not used
        let (c, fc) = node(
            r#"{"outbounds":[{"type":"trojan","tag":"C","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"c.example.com"}}]}"#,
        );
        assert_eq!(
            absorb(&mut a, fa, &c, fc),
            Absorbed::Conflict(vec!["tls.sni".into()])
        );
        assert_eq!(a.variants.as_ref().unwrap().others.len(), 1);
    }

    #[test]
    fn resolve_picks_the_targets_family_and_reports_it() {
        let (mut a, fa) = node(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p, sni: a.example.com}\n",
        );
        let (b, fb) = node(
            r#"{"outbounds":[{"type":"trojan","tag":"B","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"b.example.com"}}]}"#,
        );
        absorb(&mut a, fa, &b, fb);
        let cfg = Config {
            proxies: vec![a],
            ..Default::default()
        };
        let sni = |c: &Config| c.proxies[0].tls.as_ref().unwrap().sni.clone().unwrap();
        let mut d = Diagnostics::default();
        let sb = resolve(&cfg, &[SourceFormat::SingBox], false, &mut d);
        assert_eq!(sni(&sb), "b.example.com");
        assert!(sb.proxies[0].variants.is_none());
        assert!(d.items[0].message.contains("wrote its sing-box form"));
        let mut d = Diagnostics::default();
        let surge = resolve(&cfg, &[SourceFormat::Surge], false, &mut d);
        assert_eq!(sni(&surge), "a.example.com");
        assert!(
            d.items[0]
                .message
                .contains("so its own clash form was written")
        );
        let mut d = Diagnostics::default();
        let kept = resolve(&cfg, &[SourceFormat::SingBox], true, &mut d);
        let v = kept.proxies[0].variants.as_ref().unwrap();
        assert_eq!(v.origin, SourceFormat::SingBox);
        assert_eq!(v.others[0].0, SourceFormat::ClashYaml);
    }

    #[test]
    fn merge_patches_round_trip() {
        let m = |s: &str| {
            crate::yaml::parse(s, crate::yaml::Limits::default())
                .unwrap()
                .0
        };
        let a = m("{a: 1, b: {c: 2, d: 3}, e: 4}");
        let b = m("{a: 1, b: {c: 5, d: 3}, f: 6}");
        let (Value::Map(a), Value::Map(b)) = (a, b) else {
            panic!()
        };
        let p = diff(&a, &b);
        let keys: Vec<&str> = p.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["b", "f", "e"]);
        let mut back = apply(&a, &p);
        back.sort_by(|x, y| x.0.cmp(&y.0));
        let mut want = b.clone();
        want.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(back, want);
    }
}
