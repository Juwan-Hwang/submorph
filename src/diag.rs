//! Structured diagnostics: every dropped, approximated or repaired item is reported.

use std::fmt;

/// How serious a diagnostic is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Input was repaired or normalised; output meaning is unchanged.
    Info,
    /// Output differs from the input (approximated or partly dropped).
    Warning,
    /// An item was dropped entirely.
    Error,
}

/// What happened to the item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// Input was malformed and repaired.
    Repaired,
    /// Item could not be parsed and was skipped.
    Invalid,
    /// Target cannot express the item; it was dropped.
    Unsupported,
    /// Target expresses the item approximately.
    Approximated,
    /// A field was dropped but the item kept.
    FieldDropped,
    /// Item renamed (e.g. duplicate name).
    Renamed,
}

/// One diagnostic.
///
/// Its [`Display`](fmt::Display) form is one line for people:
/// ``warning[field dropped] proxy "HK" `ip-version`: not supported``.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Diagnostic {
    /// How serious it is.
    pub severity: Severity,
    /// What happened to the item.
    pub kind: Kind,
    /// Where: `proxy "HK 01"`, `group "Auto"`, `rule #12`, `dns`, `input line 3`.
    pub location: String,
    /// Optional field name.
    pub field: Option<String>,
    /// What happened, for people.
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        let kind = match self.kind {
            Kind::Repaired => "repaired",
            Kind::Invalid => "invalid",
            Kind::Unsupported => "unsupported",
            Kind::Approximated => "approximated",
            Kind::FieldDropped => "field dropped",
            Kind::Renamed => "renamed",
        };
        write!(f, "{sev}[{kind}] {}", self.location)?;
        if let Some(field) = &self.field {
            write!(f, " `{field}`")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl Diagnostic {
    /// JSON form for machine consumers: an object with `severity`
    /// (`info`, `warning`, `error`), `kind` (the [`Kind`] variant name),
    /// `location`, `field` (string or null) and `message`.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "severity": format!("{:?}", self.severity).to_lowercase(),
            "kind": format!("{:?}", self.kind),
            "location": self.location,
            "field": self.field,
            "message": self.message,
        })
    }
}

/// A collector passed through parsing and emitting.
#[derive(Debug, Default, Clone)]
pub struct Diagnostics {
    /// The diagnostics, in the order they were found.
    pub items: Vec<Diagnostic>,
}

impl Diagnostics {
    /// Adds a diagnostic.
    pub fn push(
        &mut self,
        severity: Severity,
        kind: Kind,
        location: impl Into<String>,
        field: Option<&str>,
        message: impl Into<String>,
    ) {
        self.items.push(Diagnostic {
            severity,
            kind,
            location: location.into(),
            field: field.map(str::to_string),
            message: message.into(),
        });
    }
    /// Adds a [`Severity::Info`] diagnostic.
    pub fn info(
        &mut self,
        kind: Kind,
        loc: impl Into<String>,
        field: Option<&str>,
        msg: impl Into<String>,
    ) {
        self.push(Severity::Info, kind, loc, field, msg)
    }
    /// Adds a [`Severity::Warning`] diagnostic.
    pub fn warn(
        &mut self,
        kind: Kind,
        loc: impl Into<String>,
        field: Option<&str>,
        msg: impl Into<String>,
    ) {
        self.push(Severity::Warning, kind, loc, field, msg)
    }
    /// Adds a [`Severity::Error`] diagnostic.
    pub fn error(
        &mut self,
        kind: Kind,
        loc: impl Into<String>,
        field: Option<&str>,
        msg: impl Into<String>,
    ) {
        self.push(Severity::Error, kind, loc, field, msg)
    }
    /// Appends every diagnostic of `other`.
    pub fn extend(&mut self, other: Diagnostics) {
        self.items.extend(other.items)
    }
    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    /// How many there are.
    pub fn len(&self) -> usize {
        self.items.len()
    }
    /// The diagnostics, in the order they were found.
    pub fn iter(&self) -> std::slice::Iter<'_, Diagnostic> {
        self.items.iter()
    }
    /// Whether any diagnostic is a [`Severity::Error`] (an item was dropped
    /// entirely).
    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }
}

impl<'a> IntoIterator for &'a Diagnostics {
    type Item = &'a Diagnostic;
    type IntoIter = std::slice::Iter<'a, Diagnostic>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

impl IntoIterator for Diagnostics {
    type Item = Diagnostic;
    type IntoIter = std::vec::IntoIter<Diagnostic>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

/// `proxy "name"` location helper.
pub fn proxy_loc(name: &str) -> String {
    format!("proxy {name:?}")
}
/// `group "name"` location helper.
pub fn group_loc(name: &str) -> String {
    format!("group {name:?}")
}
/// `rule #n` location helper (1-based).
pub fn rule_loc(i: usize, raw: &str) -> String {
    format!("rule #{} ({raw})", i + 1)
}
