use std::collections::HashMap;

/// Represents a security scheme (e.g., "bearer", "oauth2").
pub type SecurityScheme = String;

/// A map of entitlements grouped by security scheme.
pub type Entitlements = HashMap<SecurityScheme, Vec<String>>;

/// A single requirement set (map of schemes to required patterns).
pub type RequirementSet = HashMap<SecurityScheme, Vec<String>>;

/// A list of alternative requirement sets (OR'd).
pub type Requirements = Vec<RequirementSet>;

/// Maps a requirement placeholder key to the concrete resourceName it stands
/// for, e.g. {"vector_store_id": "vs_abc"}.
pub type Binding = HashMap<String, String>;

/// Why `bind_requirements` refused a requirement set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// A requirement declared a {placeholder} the Binding does not resolve.
    /// Carries the offending requirement string.
    UnboundPlaceholder(String),
    /// Strict mode: a requirement's resourceName is a wildcard. Carries the
    /// offending requirement string.
    WildcardRequirement(String),
    /// A placeholder was bound to "", "*", or a value containing ':'. "" and
    /// "*" are the wildcard spelling, not a concrete resourceName: binding one
    /// would silently widen the requirement to the whole resource class. A
    /// ':' is rejected because this port has no pre-parsed type and must
    /// re-emit the bound pattern as a string that gets re-parsed — a value
    /// containing ':' would re-split into the wrong shape there, while
    /// Go/TypeScript (which construct the pattern directly) would not;
    /// rejecting it here keeps all four ports identical. A binder that could
    /// not resolve a value must fail like an unbound placeholder rather than
    /// widen the gate or diverge across ports. Carries the offending
    /// requirement string.
    InvalidBoundValue(String),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnboundPlaceholder(s) => write!(f, "unbound placeholder in requirement {s:?}"),
            Self::WildcardRequirement(s) => {
                write!(f, "wildcard resourceName is not allowed in requirement {s:?}")
            }
            Self::InvalidBoundValue(s) => {
                write!(f, "bound value must not be empty, a wildcard, or contain ':', in requirement {s:?}")
            }
        }
    }
}

impl std::error::Error for BindError {}

/// A stable, cross-port code naming why `Pattern::validate_entitlement`
/// rejected a string. The codes (`as_str`) are a contract (SPEC.md,
/// Validation) — callers may put them in a 400 body — so never change one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidEntitlementReason {
    /// The string is empty.
    Empty,
    /// The string contains a control character (Unicode Cc) or a White_Space
    /// character.
    InvalidCharacter,
    /// More than 3 ':'-separated segments, and not the contextual form.
    TooManySegments,
    /// A contextual form whose outermost context resource is empty or
    /// contains '@', whose context name is empty, or whose intermediate
    /// context resource is empty.
    InvalidContext,
    /// A structured form with an empty resource.
    EmptyResource,
    /// A structured form with an empty verb.
    EmptyVerb,
    /// The resourceName, or a context name, is a {placeholder}.
    Placeholder,
    /// A name in a contextual form is not canonically encoded (see
    /// `encode_resource_name`).
    NonCanonicalEncoding,
}

impl InvalidEntitlementReason {
    /// The stable reason code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::InvalidCharacter => "invalid_character",
            Self::TooManySegments => "too_many_segments",
            Self::InvalidContext => "invalid_context",
            Self::EmptyResource => "empty_resource",
            Self::EmptyVerb => "empty_verb",
            Self::Placeholder => "placeholder",
            Self::NonCanonicalEncoding => "non_canonical_encoding",
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::Empty => "must not be empty",
            Self::InvalidCharacter => "must not contain whitespace or control characters",
            Self::TooManySegments => {
                "more than 3 ':'-separated segments outside the contextual form; percent-encode any ':' inside a name (see encode_resource_name)"
            }
            Self::InvalidContext => {
                "context must be <resource>:<name>@ with a non-empty resource and name; use * for any name"
            }
            Self::EmptyResource => "resource must not be empty",
            Self::EmptyVerb => "verb must not be empty",
            Self::Placeholder => {
                "a {placeholder} resourceName is literal text in a held entitlement; grant the concrete resourceName or a wildcard"
            }
            Self::NonCanonicalEncoding => {
                "a name in a contextual entitlement must be canonically encoded; see encode_resource_name"
            }
        }
    }
}

/// Returned by `Pattern::validate_entitlement`: the offending string and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidEntitlementError {
    pub entitlement: String,
    pub reason: InvalidEntitlementReason,
}

impl std::fmt::Display for InvalidEntitlementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid entitlement {:?}: {} ({})",
            self.entitlement,
            self.reason.detail(),
            self.reason.as_str()
        )
    }
}

impl std::error::Error for InvalidEntitlementError {}

/// One link of a contextual pattern's chain: the object its resource lives
/// in (SPEC.md, Contexts). Chains are ordered outermost first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternContext {
    pub resource: String,
    pub name: String,
}

/// A parsed representation of an entitlement or requirement pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// Long form: <resource>:<resourceName>:<verb>, optionally scoped by a
    /// context chain (`contexts`, outermost first; empty for every
    /// non-contextual form).
    Structured {
        resource: String,
        name: String,
        verb: String,
        contexts: Vec<PatternContext>,
    },
    /// Opaque form: <string>
    Opaque(String),
}

impl Pattern {
    /// Reports whether `s` is a well-formed HELD entitlement: an opaque scope
    /// (no ':'), <resource>:<verb>, <resource>:<resourceName>:<verb>, or the
    /// contextual form. Returns the first failed check, in this order: empty;
    /// a control (Cc) or White_Space character; more than 3 segments and not
    /// contextual; an invalid context; an empty resource; an empty verb; a
    /// {placeholder} resourceName or context name; a non-canonical name in a
    /// contextual form. An empty resourceName stays legal ("apitokens::mint"),
    /// as do wildcards and the verb "all". Strings of at most 3 segments get no
    /// new rejections in 0.7.0.
    ///
    /// `parse` is deliberately lenient: a malformed string becomes an opaque
    /// scope or a pattern that never matches. This is the strict counterpart
    /// for a writer that accepts entitlements from a person or from
    /// configuration and must reject them before they are stored.
    ///
    /// A held {placeholder} is rejected because it is literal text on the held
    /// side: it grants nothing a caller can address, and against a caller that
    /// skipped `bind_requirements` it would literally match the unbound
    /// requirement.
    pub fn validate_entitlement(s: &str) -> Result<(), InvalidEntitlementError> {
        Self::validate(s, false)
    }

    /// `validate_entitlement` for a REQUIREMENT string: the same checks, in
    /// the same order, with the same reason codes, except that a
    /// {placeholder} resourceName or context name is legal -- on the
    /// requirement side it is the hole `bind_requirements` fills. Use it to check a requirement
    /// declared in configuration before relying on it.
    pub fn validate_requirement(s: &str) -> Result<(), InvalidEntitlementError> {
        Self::validate(s, true)
    }

    fn validate(s: &str, allow_placeholder: bool) -> Result<(), InvalidEntitlementError> {
        let invalid = |reason| {
            Err(InvalidEntitlementError {
                entitlement: s.to_string(),
                reason,
            })
        };

        if s.is_empty() {
            return invalid(InvalidEntitlementReason::Empty);
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return invalid(InvalidEntitlementReason::InvalidCharacter);
        }

        if !s.contains(':') {
            return Ok(());
        }
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() > 3 {
            return match split_contexts(&parts) {
                None => invalid(InvalidEntitlementReason::TooManySegments),
                Some((contexts, resource)) => {
                    match validate_contextual(&parts, &contexts, &resource, allow_placeholder) {
                        Some(reason) => invalid(reason),
                        None => Ok(()),
                    }
                }
            };
        }
        if parts[0].is_empty() {
            return invalid(InvalidEntitlementReason::EmptyResource);
        }
        if parts[parts.len() - 1].is_empty() {
            return invalid(InvalidEntitlementReason::EmptyVerb);
        }
        if !allow_placeholder && parts.len() == 3 && Pattern::parse(s).placeholder().is_some() {
            return invalid(InvalidEntitlementReason::Placeholder);
        }
        Ok(())
    }

    /// Parses a pattern string into a Pattern enum. Four or more segments
    /// are the contextual form when every middle segment carries an '@'
    /// (SPEC.md, Contexts), and opaque otherwise, exactly as before contexts
    /// existed.
    pub fn parse(s: &str) -> Self {
        let parts: Vec<&str> = s.split(':').collect();
        match parts.len() {
            3 => Self::Structured {
                resource: parts[0].to_string(),
                name: parts[1].to_string(),
                verb: parts[2].to_string(),
                contexts: Vec::new(),
            },
            2 => Self::Structured {
                resource: parts[0].to_string(),
                name: "*".to_string(),
                verb: parts[1].to_string(),
                contexts: Vec::new(),
            },
            n if n >= 4 => match split_contexts(&parts) {
                Some((contexts, resource)) => Self::Structured {
                    resource,
                    name: parts[n - 2].to_string(),
                    verb: parts[n - 1].to_string(),
                    contexts,
                },
                None => Self::Opaque(s.to_string()),
            },
            _ => Self::Opaque(s.to_string()),
        }
    }

    /// Returns the binding key when this pattern's resourceName has the form
    /// "{key}", else None. "{}" is a literal resourceName, not a placeholder.
    /// Meaningful only on the requirement side; held-side placeholders are
    /// literal text. Context-name placeholders are not reported here; use
    /// `has_placeholder` to ask whether the pattern has any placeholder.
    pub fn placeholder(&self) -> Option<&str> {
        match self {
            Self::Structured { name, .. } => placeholder_key(name),
            _ => None,
        }
    }

    /// Reports whether this pattern's resourceName is a wildcard. Note `parse`
    /// maps the short form (<resource>:<verb>) to `name: "*"`. Context names
    /// are not considered; `has_wildcard_name` is the check strict mode uses.
    pub fn is_wildcard_name(&self) -> bool {
        matches!(self, Self::Structured { name, .. } if is_wildcard(name))
    }

    /// The context chain, outermost first; empty for every non-contextual form.
    fn contexts(&self) -> &[PatternContext] {
        match self {
            Self::Structured { contexts, .. } => contexts,
            Self::Opaque(_) => &[],
        }
    }

    /// Whether the resourceName or any context name is a wildcard: the
    /// requirement spellings strict mode rejects. A {placeholder} is never a
    /// wildcard.
    pub fn has_wildcard_name(&self) -> bool {
        self.is_wildcard_name() || self.contexts().iter().any(|c| is_wildcard(&c.name))
    }

    /// Whether the resourceName or any context name is a {placeholder}.
    pub fn has_placeholder(&self) -> bool {
        self.placeholder().is_some() || self.contexts().iter().any(|c| placeholder_key(&c.name).is_some())
    }

    /// Re-emits a structured pattern as its string form, contexts included.
    fn render(&self) -> String {
        match self {
            Self::Structured { resource, name, verb, contexts } => {
                let mut out = String::new();
                for c in contexts {
                    out.push_str(&c.resource);
                    out.push(':');
                    out.push_str(&c.name);
                    out.push('@');
                }
                out.push_str(&format!("{resource}:{name}:{verb}"));
                out
            }
            Self::Opaque(s) => s.clone(),
        }
    }

    /// Checks if this pattern (as an entitlement) satisfies the required pattern.
    pub fn satisfies(&self, required: &Pattern) -> bool {
        match (self, required) {
            (Self::Opaque(e), Self::Opaque(r)) => e == r,
            (
                Self::Structured {
                    resource: er,
                    name: en,
                    verb: ev,
                    contexts: ec,
                },
                Self::Structured {
                    resource: rr,
                    name: rn,
                    verb: rv,
                    contexts: rc,
                },
            ) => {
                // Resource types must match
                if er != rr {
                    return false;
                }

                // Verb must match exactly or entitlement verb is "all"
                if ev != rv && ev != "all" {
                    return false;
                }

                // Name must match exactly, or either is a wildcard
                if en != rn && en != "*" && !en.is_empty() && rn != "*" && !rn.is_empty() {
                    return false;
                }

                // Context: the held chain must cover the required one. Unlike
                // the resourceName rule above, a wildcard counts on the held
                // side only.
                context_covers(ec, rc)
            }
            // Mixed forms only match exactly if they are identical strings (unlikely given parse logic)
            _ => false,
        }
    }

    /// Reports whether this pattern (as a HELD entitlement) is equal to or
    /// BROADER than `requested`. This is the predicate for attenuation
    /// (minting a token that carries a subset of the caller's authority).
    /// Unlike `satisfies` (request-time matching), a wildcard resourceName is
    /// honored ONLY on the held side: a specific grant cannot dominate a
    /// wildcard request, so a mint can never broaden authority.
    ///
    /// Opaque scopes dominate only by exact match.
    pub fn dominates(&self, requested: &Pattern) -> bool {
        match (self, requested) {
            (Self::Opaque(h), Self::Opaque(r)) => h == r,
            (
                Self::Structured {
                    resource: hr,
                    name: hn,
                    verb: hv,
                    contexts: hc,
                },
                Self::Structured {
                    resource: rr,
                    name: rn,
                    verb: rv,
                    contexts: rc,
                },
            ) => {
                // Resource type must match.
                if hr != rr {
                    return false;
                }

                // Verb: held "all" dominates any; otherwise verbs must match.
                // A requested "all" is NOT dominated by a specific held verb.
                if hv != "all" && hv != rv {
                    return false;
                }

                // resourceName: a wildcard is honored ONLY on the held side.
                if !is_wildcard(hn) && hn != rn {
                    return false;
                }

                // Context: held must cover the requested chain.
                context_covers(hc, rc)
            }
            // Mixed forms never dominate.
            _ => false,
        }
    }

    /// Returns `None` when every requested entitlement is dominated by at
    /// least one held entitlement. Otherwise returns the first requested
    /// entitlement (as its original string) that no held entitlement
    /// dominates.
    pub fn verify_attenuation(held: &[String], requested: &[String]) -> Option<String> {
        let held_patterns: Vec<Pattern> = held.iter().map(|s| Pattern::parse(s)).collect();
        for req in requested {
            let req_pattern = Pattern::parse(req);
            let dominated = held_patterns.iter().any(|h| h.dominates(&req_pattern));
            if !dominated {
                return Some(req.clone());
            }
        }
        None
    }

    /// Returns the subset of `entitlements` with every entry removed that is
    /// strictly dominated by another entry, or that is an exact /
    /// equivalent-form duplicate (e.g. "pages:read", "pages::read",
    /// "pages:*:read" collapse to the first-seen one). The result grants
    /// exactly the same authority as the input; survivors keep their original
    /// strings and their first-seen order.
    ///
    /// Built purely on `dominates`, so it can never drift from attenuation.
    /// Opaque and malformed scopes collapse only by exact equality.
    pub fn compact(entitlements: &[String]) -> Vec<String> {
        let patterns: Vec<Pattern> = entitlements.iter().map(|s| Pattern::parse(s)).collect();
        let mut survivors: Vec<String> = Vec::new();
        let mut survivor_patterns: Vec<Pattern> = Vec::new();
        for (i, ep) in patterns.iter().enumerate() {
            // (1) Drop if some OTHER entry strictly dominates it.
            let strictly_dominated = patterns
                .iter()
                .enumerate()
                .any(|(j, op)| i != j && op.dominates(ep) && !ep.dominates(op));
            if strictly_dominated {
                continue;
            }
            // (2) Maximal; keep unless an equivalent survivor already present.
            let dup = survivor_patterns
                .iter()
                .any(|sp| sp.dominates(ep) && ep.dominates(sp));
            if !dup {
                survivors.push(entitlements[i].clone());
                survivor_patterns.push(ep.clone());
            }
        }
        survivors
    }
}

/// Returns the binding key when a name has the form "{key}", else None.
/// "{}" is a literal name, not a placeholder.
fn placeholder_key(name: &str) -> Option<&str> {
    if name.len() > 2 && name.starts_with('{') && name.ends_with('}') {
        Some(&name[1..name.len() - 1])
    } else {
        None
    }
}

/// Whether a name is a wildcard ("*" or empty).
fn is_wildcard(name: &str) -> bool {
    name.is_empty() || name == "*"
}

/// Recognizes the contextual form. `parts` is the string split on ':' and has
/// at least 4 entries. Returns the context chain and the pattern's own
/// resource, or None when some middle segment has no '@' (then the string
/// stays opaque). Each middle segment splits at its LAST '@': a resource never
/// contains '@', so a context name may.
fn split_contexts(parts: &[&str]) -> Option<(Vec<PatternContext>, String)> {
    let middles = &parts[1..parts.len() - 2];
    if !middles.iter().all(|seg| seg.contains('@')) {
        return None;
    }
    let mut contexts = Vec::with_capacity(middles.len());
    let mut ctx_resource = parts[0].to_string();
    for seg in middles {
        let (name, next) = seg.rsplit_once('@').expect("checked above");
        contexts.push(PatternContext {
            resource: ctx_resource,
            name: name.to_string(),
        });
        ctx_resource = next.to_string();
    }
    Some((contexts, ctx_resource))
}

/// Checks 4-8 of SPEC.md, Validation, on a contextual string.
fn validate_contextual(
    parts: &[&str],
    contexts: &[PatternContext],
    resource: &str,
    allow_placeholder: bool,
) -> Option<InvalidEntitlementReason> {
    if parts[0].is_empty() || parts[0].contains('@') {
        return Some(InvalidEntitlementReason::InvalidContext);
    }
    for (i, c) in contexts.iter().enumerate() {
        if c.name.is_empty() || (i > 0 && c.resource.is_empty()) {
            return Some(InvalidEntitlementReason::InvalidContext);
        }
    }
    if resource.is_empty() {
        return Some(InvalidEntitlementReason::EmptyResource);
    }
    let n = parts.len();
    let resource_name = parts[n - 2];
    if parts[n - 1].is_empty() {
        return Some(InvalidEntitlementReason::EmptyVerb);
    }
    if !allow_placeholder
        && (placeholder_key(resource_name).is_some()
            || contexts.iter().any(|c| placeholder_key(&c.name).is_some()))
    {
        return Some(InvalidEntitlementReason::Placeholder);
    }
    let is_placeholder = |name: &str| allow_placeholder && placeholder_key(name).is_some();
    if !is_wildcard(resource_name) && !is_placeholder(resource_name) && !is_canonical_resource_name(resource_name) {
        return Some(InvalidEntitlementReason::NonCanonicalEncoding);
    }
    if contexts
        .iter()
        .any(|c| c.name != "*" && !is_placeholder(&c.name) && !is_canonical_resource_name(&c.name))
    {
        return Some(InvalidEntitlementReason::NonCanonicalEncoding);
    }
    None
}

/// Whether a held context chain covers a required one: held must be an
/// ordered subsequence of req, pair by pair (SPEC.md, Context coverage). A
/// context-less held grant covers every context; a contextual one never
/// covers a context-less requirement. Taking the earliest match for each held
/// link is enough to decide whether held embeds in req.
fn context_covers(held: &[PatternContext], req: &[PatternContext]) -> bool {
    let mut j = 0;
    for h in held {
        while j < req.len() && !pair_covers(h, &req[j]) {
            j += 1;
        }
        if j == req.len() {
            return false;
        }
        j += 1;
    }
    true
}

/// A wildcard context name counts on the held side only.
fn pair_covers(h: &PatternContext, r: &PatternContext) -> bool {
    h.resource == r.resource && (is_wildcard(&h.name) || h.name == r.name)
}

/// The canonical must-encode byte set: controls and space, '%', ':', '{',
/// '}', DEL, and every non-ASCII byte.
fn must_encode(b: u8) -> bool {
    b <= 0x20 || b == b'%' || b == b':' || b == b'{' || b == b'}' || b >= 0x7F
}

fn encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if must_encode(b) {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Returned by `encode_resource_name` for a name with no canonical encoding:
/// the empty name, which would encode to the wildcard spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidResourceNameError;

impl std::fmt::Display for InvalidResourceNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "resource name must be non-empty, well-formed UTF-8")
    }
}

impl std::error::Error for InvalidResourceNameError {}

/// Returns the canonical encoding of a resourceName or context name
/// (SPEC.md, Encoding): each must-encode byte of the name's UTF-8 form
/// becomes %XX with upper-case hex, and every other byte, including '/', '@'
/// and '*', stays raw. A name that is exactly "*" encodes as "%2A", so a
/// literal can never become a wildcard. The empty name has no encoding.
///
/// The library never decodes a name: matching compares bytes, so every writer
/// of a grant or requirement must produce this form.
pub fn encode_resource_name(name: &str) -> Result<String, InvalidResourceNameError> {
    if name.is_empty() {
        return Err(InvalidResourceNameError);
    }
    if name == "*" {
        return Ok("%2A".to_string());
    }
    Ok(encode_bytes(name.as_bytes()))
}

/// Reports whether `s` is exactly what `encode_resource_name` produces for
/// some name: it percent-decodes cleanly to a non-empty, well-formed UTF-8
/// name and re-encodes to itself. A wildcard ("*" or "") is not a name, so it
/// is not canonical; "%2A" is.
pub fn is_canonical_resource_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            decoded.push(bytes[i]);
            i += 1;
            continue;
        }
        let hex = |b: u8| (b as char).to_digit(16);
        match (bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex)) {
            (Some(hi), Some(lo)) => decoded.push((hi << 4 | lo) as u8),
            _ => return false,
        }
        i += 3;
    }
    match String::from_utf8(decoded) {
        Ok(name) => encode_resource_name(&name).is_ok_and(|enc| enc == s),
        Err(_) => false,
    }
}

/// A caller's entitlements, parsed once for reuse across many verifications
/// (`EntitlementsChecker::parse_entitlements`).
#[derive(Debug, Clone)]
pub struct ParsedEntitlements {
    patterns: HashMap<String, Vec<Pattern>>,
}

/// The main entitlements checker.
///
/// Patterns are parsed on every call and never interned, so caller-supplied
/// strings cannot pin memory or contend on a lock (SPEC.md, Performance).
pub struct EntitlementsChecker {
    anonymous_entitlements: Vec<Pattern>,
    base_entitlements: Vec<Pattern>,
    default_scheme: String,
    strict_requirements: bool,
}

impl EntitlementsChecker {
    pub fn new(anonymous_entitlements: Vec<String>, default_scheme: String) -> Self {
        let parsed_anon = anonymous_entitlements.iter().map(|s| Pattern::parse(s)).collect();
        Self {
            anonymous_entitlements: parsed_anon,
            base_entitlements: Vec::new(),
            default_scheme,
            strict_requirements: false,
        }
    }

    /// Sets the base entitlements: patterns that apply to every caller
    /// (authenticated or anonymous) under the default scheme. Unlike
    /// `anonymous_entitlements` (which apply only when the caller's
    /// entitlements map is empty), base entitlements form a floor of grants
    /// that every request receives.
    ///
    /// Replaces any previously set base entitlements. Consuming-self
    /// builder; intended for use during checker construction.
    pub fn with_base_entitlements(mut self, patterns: Vec<String>) -> Self {
        self.base_entitlements = patterns.iter().map(|s| Pattern::parse(s)).collect();
        self
    }

    /// Rejects wildcard resourceNames on the requirement side. Never affects
    /// entitlements, where wildcards remain meaningful.
    ///
    /// When enabled, `bind_requirements` returns `BindError::WildcardRequirement`
    /// (the loud path) and `verify` treats both a wildcard requirement and an
    /// unbound placeholder as unsatisfiable (a fail-closed backstop for callers
    /// that skip binding).
    ///
    /// Defaults to false; a future major version will default it to true.
    pub fn with_strict_requirements(mut self, strict: bool) -> Self {
        self.strict_requirements = strict;
        self
    }

    /// Substitutes every {placeholder} resourceName in `reqs` with its value
    /// from `b`, returning the rewritten requirements. Sets containing no
    /// placeholder are returned unchanged.
    ///
    /// An unbound placeholder is an error, never a pass. Keys in `b` that match
    /// no placeholder are ignored, so a caller may pass a superset.
    pub fn bind_requirements(
        &self,
        reqs: &Requirements,
        b: &Binding,
    ) -> Result<Requirements, BindError> {
        // Two passes, mirroring the Go reference (`go/entitlements.go`,
        // `BindRequirements`): under strict mode, sweep EVERY requirement for
        // a wildcard resourceName first, and only then resolve placeholders.
        //
        // A single interleaved pass (checking wildcard-ness and resolving a
        // placeholder for each item as we go) makes the reported error
        // depend on the item's position in the list: an unbound placeholder
        // earlier in a requirement set would return UnboundPlaceholder before
        // a wildcard later in the same set is ever reached, while the same
        // set reversed would return WildcardRequirement. Go always reports
        // WildcardRequirement regardless of position because it scans
        // everything up front. Do not "simplify" this back into one pass —
        // that would silently reintroduce order-dependent errors and drift
        // from the Go reference (see strict_wildcard_error_is_order_independent).
        if self.strict_requirements {
            for set in reqs {
                for list in set.values() {
                    for s in list {
                        if Pattern::parse(s).has_wildcard_name() {
                            return Err(BindError::WildcardRequirement(s.clone()));
                        }
                    }
                }
            }
        }

        // The sweep above already guarantees no wildcard resourceName
        // remains, so this pass only needs to resolve placeholders.
        let mut out = Requirements::with_capacity(reqs.len());
        for set in reqs {
            let mut new_set = RequirementSet::new();
            for (scheme, list) in set {
                let mut new_list = Vec::with_capacity(list.len());
                for s in list {
                    let p = Pattern::parse(s);
                    if !p.has_placeholder() {
                        new_list.push(s.clone());
                        continue;
                    }
                    // "" and "*" are the wildcard spelling, not concrete
                    // names: binding one would widen the requirement to the
                    // whole class. A ':' is rejected too: this port has no
                    // pre-parsed type and must re-emit the bound pattern as a
                    // string below, which `Pattern::parse` then re-splits on
                    // ':' — a bound value containing one would re-split into
                    // the wrong shape and the pattern would silently become
                    // opaque, diverging from Go/TypeScript, which construct
                    // the pattern directly and never re-split it. Rejecting
                    // the colon here is what keeps all four ports identical.
                    // A bound '@' is fine: the last-'@' rule re-parses it.
                    // Fail like an unbound placeholder in every case.
                    let bind = |name: &str| -> Result<String, BindError> {
                        match placeholder_key(name) {
                            None => Ok(name.to_string()),
                            Some(key) => {
                                let v = b
                                    .get(key)
                                    .ok_or_else(|| BindError::UnboundPlaceholder(s.clone()))?;
                                if v.is_empty() || v == "*" || v.contains(':') || placeholder_key(v).is_some() {
                                    return Err(BindError::InvalidBoundValue(s.clone()));
                                }
                                Ok(v.clone())
                            }
                        }
                    };
                    match &p {
                        Pattern::Structured { resource, name, verb, contexts } => {
                            let bound = Pattern::Structured {
                                resource: resource.clone(),
                                name: bind(name)?,
                                verb: verb.clone(),
                                contexts: contexts
                                    .iter()
                                    .map(|c| {
                                        Ok(PatternContext {
                                            resource: c.resource.clone(),
                                            name: bind(&c.name)?,
                                        })
                                    })
                                    .collect::<Result<_, BindError>>()?,
                            };
                            new_list.push(bound.render());
                        }
                        Pattern::Opaque(_) => unreachable!("placeholder implies Structured"),
                    }
                }
                new_set.insert(scheme.clone(), new_list);
            }
            out.push(new_set);
        }
        Ok(out)
    }

    /// Returns the requirement strings whose resourceName is a wildcard — the
    /// spellings strict mode rejects outright. De-duplicated, first-seen
    /// order.
    ///
    /// It is a migration inventory, not a complete strict-mode pre-flight:
    /// strict also rejects an unbound placeholder at verification time, which
    /// this query does not report (a placeholder is the migration's
    /// destination, not a target). An empty result means no requirement still
    /// uses a wildcard spelling.
    ///
    /// It is a pure query so a caller may log, count, or fail in its own
    /// idiom. Use it to inventory what remains to migrate before enabling
    /// `with_strict_requirements`.
    pub fn wildcard_requirements(&self, reqs: &Requirements) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for set in reqs {
            for list in set.values() {
                for s in list {
                    if Pattern::parse(s).has_wildcard_name() && !out.contains(s) {
                        out.push(s.clone());
                    }
                }
            }
        }
        out
    }

    /// Parses a caller's entitlements once, for reuse across many
    /// `verify_parsed_entitlements` calls (e.g. one per protected tag).
    pub fn parse_entitlements(&self, user_entitlements: &Entitlements) -> ParsedEntitlements {
        ParsedEntitlements {
            patterns: user_entitlements
                .iter()
                .map(|(scheme, list)| (scheme.clone(), list.iter().map(|s| Pattern::parse(s)).collect()))
                .collect(),
        }
    }

    /// Verifies if the user's entitlements satisfy any of the requirements.
    pub fn verify(&self, user_entitlements: &Entitlements, requirements: &Requirements) -> bool {
        if requirements.is_empty() {
            return true;
        }
        self.verify_parsed_entitlements(&self.parse_entitlements(user_entitlements), requirements)
    }

    /// `verify` against entitlements already parsed by `parse_entitlements`.
    pub fn verify_parsed_entitlements(&self, entitlements: &ParsedEntitlements, requirements: &Requirements) -> bool {
        if requirements.is_empty() {
            return true;
        }

        let parsed = &entitlements.patterns;
        let is_anonymous = parsed.is_empty() || parsed.values().all(|v| v.is_empty());

        for req_set in requirements {
            if self.verify_set(parsed, req_set, is_anonymous) {
                return true;
            }
        }

        false
    }

    /// Checks that every (scheme, requirement-list) pair in `req_set` is satisfied.
    /// Each requirement must be met by the caller's own entitlements, the base bag,
    /// or (when `is_anonymous`) the anonymous bag. Returns false on the first
    /// unsatisfied requirement (AND semantics across schemes and patterns).
    fn verify_set(
        &self,
        user_patterns: &HashMap<String, Vec<Pattern>>,
        req_set: &RequirementSet,
        is_anonymous: bool,
    ) -> bool {
        for (scheme, required_patterns) in req_set {
            let user_list_present = user_patterns.contains_key(scheme);
            let has_fallback = scheme == &self.default_scheme
                && (!self.base_entitlements.is_empty()
                    || (is_anonymous && !self.anonymous_entitlements.is_empty()));
            if !user_list_present && !has_fallback {
                return false;
            }

            let empty: Vec<Pattern> = Vec::new();
            let user_list = user_patterns.get(scheme).unwrap_or(&empty);

            for req_str in required_patterns {
                let req_p = Pattern::parse(req_str);

                // Strict backstop for callers that skip bind_requirements: a
                // wildcard requirement is an illegal spelling and an unbound
                // placeholder was never resolved. Both are unsatisfiable rather
                // than silently admitted — a held wildcard would match either.
                if self.strict_requirements && (req_p.has_placeholder() || req_p.has_wildcard_name()) {
                    return false;
                }

                let satisfied_by_user = user_list.iter().any(|p| p.satisfies(&req_p));
                let satisfied_by_base = scheme == &self.default_scheme
                    && self.base_entitlements.iter().any(|p| p.satisfies(&req_p));
                let satisfied_by_anon = scheme == &self.default_scheme
                    && is_anonymous
                    && self.anonymous_entitlements.iter().any(|p| p.satisfies(&req_p));
                if !satisfied_by_user && !satisfied_by_base && !satisfied_by_anon {
                    return false;
                }
            }
        }
        true
    }

    /// Verifies access for a specific resource instance.
    pub fn verify_resource(
        &self,
        user_entitlements: &Entitlements,
        resource: &str,
        name: &str,
        verb: &str,
        additional_requirements: &Requirements,
    ) -> bool {
        // The identity is assembled as "<resource>:<name>:<verb>", so a ':'
        // in any part would re-split it into another shape: before 0.7.0 an
        // opaque string that matched nothing, and since then possibly a
        // contextual pattern on a different resource type ("files" +
        // "a@secrets:prod" reads as secrets:prod in context files:a). Such a
        // part, or an empty resource or name, is denied, as Go and TypeScript
        // reject it with an error.
        if resource.is_empty() || name.is_empty() || [resource, name, verb].iter().any(|p| p.contains(':')) {
            return false;
        }
        let identity_req = format!("{}:{}:{}", resource, name, verb);

        if additional_requirements.is_empty() {
            let mut set = RequirementSet::new();
            set.insert(self.default_scheme.clone(), vec![identity_req]);
            return self.verify(user_entitlements, &vec![set]);
        }

        let mut combined_requirements = Vec::new();
        for set in additional_requirements {
            let mut new_set = set.clone();
            new_set
                .entry(self.default_scheme.clone())
                .or_default()
                .push(identity_req.clone());
            combined_requirements.push(new_set);
        }

        self.verify(user_entitlements, &combined_requirements)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pattern_parse() {
        assert_eq!(
            Pattern::parse("pages:/foo:read"),
            Pattern::Structured {
                resource: "pages".to_string(),
                name: "/foo".to_string(),
                verb: "read".to_string(),
                contexts: vec![]
            }
        );
        assert_eq!(
            Pattern::parse("pages:read"),
            Pattern::Structured {
                resource: "pages".to_string(),
                name: "*".to_string(),
                verb: "read".to_string(),
                contexts: vec![]
            }
        );
        assert_eq!(Pattern::parse("admin"), Pattern::Opaque("admin".to_string()));
    }

    #[test]
    fn test_verify() {
        let checker = EntitlementsChecker::new(vec!["anonymous:read".to_string()], "bearer".to_string());
        
        let mut entitlements = Entitlements::new();
        entitlements.insert("bearer".to_string(), vec!["pages:foo:read".to_string()]);
        
        // Simple match
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["pages:foo:read".to_string()]);
        let requirements = vec![req_set];
        assert!(checker.verify(&entitlements, &requirements));
        
        // Wildcard match
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["pages:*:read".to_string()]);
        let requirements = vec![req_set];
        assert!(checker.verify(&entitlements, &requirements));

        // Authed caller does NOT get the anonymous bag (regression for issue #3)
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["anonymous:*:read".to_string()]);
        let requirements = vec![req_set];
        assert!(!checker.verify(&entitlements, &requirements));

        // Anonymous caller DOES get the anonymous bag
        let empty_entitlements = Entitlements::new();
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["anonymous:*:read".to_string()]);
        let requirements = vec![req_set];
        assert!(checker.verify(&empty_entitlements, &requirements));

        // Failing match
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["pages:foo:write".to_string()]);
        let requirements = vec![req_set];
        assert!(!checker.verify(&entitlements, &requirements));

        // OR match
        let mut req_set1 = RequirementSet::new();
        req_set1.insert("bearer".to_string(), vec!["pages:foo:write".to_string()]);
        let mut req_set2 = RequirementSet::new();
        req_set2.insert("bearer".to_string(), vec!["pages:foo:read".to_string()]);
        let requirements = vec![req_set1, req_set2];
        assert!(checker.verify(&entitlements, &requirements));
    }

    #[test]
    fn test_verify_resource() {
        let checker = EntitlementsChecker::new(vec![], "bearer".to_string());
        let mut entitlements = Entitlements::new();
        entitlements.insert("bearer".to_string(), vec!["pages:foo:read".to_string(), "admin".to_string()]);

        // Identity check
        assert!(checker.verify_resource(&entitlements, "pages", "foo", "read", &vec![]));
        assert!(!checker.verify_resource(&entitlements, "pages", "bar", "read", &vec![]));

        // Identity + additional requirements
        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["admin".to_string()]);
        let additional = vec![req_set];
        assert!(checker.verify_resource(&entitlements, "pages", "foo", "read", &additional));

        let mut req_set = RequirementSet::new();
        req_set.insert("bearer".to_string(), vec!["superadmin".to_string()]);
        let additional = vec![req_set];
        assert!(!checker.verify_resource(&entitlements, "pages", "foo", "read", &additional));
    }

    #[test]
    fn test_anonymous_vs_base() {
        let checker = EntitlementsChecker::new(
            vec!["anon:read".to_string()],
            "bearer".to_string(),
        )
        .with_base_entitlements(vec!["base:read".to_string()]);

        let mut authed = Entitlements::new();
        authed.insert("bearer".to_string(), vec!["pages:foo:read".to_string()]);
        let anonymous = Entitlements::new();

        let need_anon = vec![{
            let mut s = RequirementSet::new();
            s.insert("bearer".to_string(), vec!["anon:read".to_string()]);
            s
        }];
        let need_base = vec![{
            let mut s = RequirementSet::new();
            s.insert("bearer".to_string(), vec!["base:read".to_string()]);
            s
        }];

        // Authed caller: base yes, anon no
        assert!(checker.verify(&authed, &need_base));
        assert!(!checker.verify(&authed, &need_anon));

        // Anonymous caller: both
        assert!(checker.verify(&anonymous, &need_base));
        assert!(checker.verify(&anonymous, &need_anon));

        // Authed caller with only an empty scheme list is still anonymous
        let mut empty_list = Entitlements::new();
        empty_list.insert("bearer".to_string(), vec![]);
        assert!(checker.verify(&empty_list, &need_anon));

        // Caller with entitlements in a different scheme is NOT anonymous
        let mut other_scheme = Entitlements::new();
        other_scheme.insert("oauth2".to_string(), vec!["scope1".to_string()]);
        assert!(!checker.verify(&other_scheme, &need_anon));
    }

    #[test]
    fn test_anonymous_vs_base_via_verify_resource() {
        // Authed caller satisfies identity via base
        let base_checker = EntitlementsChecker::new(vec![], "bearer".to_string())
            .with_base_entitlements(vec!["pages:/foo:read".to_string()]);
        let mut authed = Entitlements::new();
        authed.insert("bearer".to_string(), vec!["other:read".to_string()]);
        assert!(base_checker.verify_resource(&authed, "pages", "/foo", "read", &vec![]));

        // Anonymous caller satisfies identity via base
        let anonymous = Entitlements::new();
        assert!(base_checker.verify_resource(&anonymous, "pages", "/foo", "read", &vec![]));

        // Authed caller does NOT satisfy identity via anonymous bag
        let anon_checker = EntitlementsChecker::new(
            vec!["pages:/foo:read".to_string()],
            "bearer".to_string(),
        );
        assert!(!anon_checker.verify_resource(&authed, "pages", "/foo", "read", &vec![]));

        // Anonymous caller DOES satisfy identity via anonymous bag
        assert!(anon_checker.verify_resource(&anonymous, "pages", "/foo", "read", &vec![]));
    }

    #[test]
    fn test_dominates() {
        let cases: Vec<(&str, &str, bool)> = vec![
            ("vector_stores::write", "vector_stores:X:write", true), // held wildcard dominates specific
            ("vector_stores:*:write", "vector_stores:X:write", true), // explicit * on held side
            ("vector_stores:X:write", "vector_stores:*:write", false), // specific CANNOT widen to wildcard
            ("vector_stores:X:write", "vector_stores::write", false), // specific CANNOT widen to empty(*)
            ("vector_stores:X:write", "vector_stores:X:write", true), // exact
            ("vector_stores:X:write", "vector_stores:Y:write", false), // different resourceName
            ("functions:/api/v1/files:all", "functions:/api/v1/files:write", true), // verb all dominates
            ("functions:/api/v1/files:write", "functions:/api/v1/files:all", false), // requested all not dominated
            ("functions:/x:write", "pages:/x:write", false), // different resource
            ("functions:/api/v1/files:read", "functions:/api/v1/files:write", false), // different verb
            ("admin", "admin", true),    // opaque exact
            ("admin", "billing", false), // opaque mismatch
            ("functions:read", "functions:/api/v1/files:read", true), // short held == functions:*:read
        ];

        for (held, requested, want) in cases {
            let hp = Pattern::parse(held);
            let rp = Pattern::parse(requested);
            assert_eq!(
                hp.dominates(&rp),
                want,
                "Dominates({held:?},{requested:?}) want {want}"
            );
        }
    }

    #[test]
    fn test_verify_attenuation() {
        // A SPECIFIC held grant cannot be widened to a wildcard request.
        let held = vec!["vector_stores:X:read".to_string()];
        let requested = vec![
            "vector_stores:X:read".to_string(),
            "vector_stores:*:read".to_string(),
        ];
        assert_eq!(
            Pattern::verify_attenuation(&held, &requested),
            Some("vector_stores:*:read".to_string())
        );

        // Wildcard held (medium-form == vector_stores:*:read) dominates a specific request.
        let held2 = vec![
            "functions:/api/v1/files:write".to_string(),
            "vector_stores::read".to_string(),
        ];
        let requested2 = vec![
            "functions:/api/v1/files:write".to_string(),
            "vector_stores:X:read".to_string(),
        ];
        assert_eq!(Pattern::verify_attenuation(&held2, &requested2), None);
    }

    #[test]
    fn test_with_base_entitlements_replaces() {
        let checker = EntitlementsChecker::new(vec![], "bearer".to_string())
            .with_base_entitlements(vec!["first:read".to_string()])
            .with_base_entitlements(vec!["second:read".to_string()]);

        let mut authed = Entitlements::new();
        authed.insert("bearer".to_string(), vec!["pages:foo:read".to_string()]);

        let need_first = vec![{
            let mut s = RequirementSet::new();
            s.insert("bearer".to_string(), vec!["first:read".to_string()]);
            s
        }];
        let need_second = vec![{
            let mut s = RequirementSet::new();
            s.insert("bearer".to_string(), vec!["second:read".to_string()]);
            s
        }];

        assert!(!checker.verify(&authed, &need_first));
        assert!(checker.verify(&authed, &need_second));
    }

    fn compact_real_world_input() -> Vec<String> {
        [
            "functions:/v1/users:read",
            "functions:/v1/users:create",
            "functions:/v1/users:update",
            "functions:/v1/users:delete",
            "users:me:read",
            "users:me:create",
            "users:me:update",
            "users:me:delete",
            "apitokens::mint",
            "apitokens::revoke",
            "vector_stores:system:read",
            "functions:/api/v1/vector_stores:read",
            "functions:/api/v1/vector_stores:create",
            "functions:/api/v1/vector_stores:update",
            "functions:/api/v1/vector_stores:delete",
            "functions:/api/v1/files:read",
            "functions:/api/v1/files:create",
            "functions:/api/v1/files:update",
            "functions:/api/v1/files:delete",
            "functions:/api/v1/search:read",
            "functions:/api/v1/search:create",
            "functions:/api/v1/search:update",
            "functions:/api/v1/search:delete",
            "functions:/api/v1/uploads:read",
            "functions:/api/v1/uploads:create",
            "functions:/api/v1/uploads:update",
            "functions:/api/v1/uploads:delete",
            "functions:/api/v1/ingest:read",
            "functions:/api/v1/ingest:create",
            "functions:/api/v1/ingest:update",
            "functions:/api/v1/ingest:delete",
            "functions:/api/v1/mcp:read",
            "functions:/api/v1/mcp:create",
            "functions:/api/v1/mcp:update",
            "functions:/api/v1/mcp:delete",
            "functions:/api/v1/events:read",
            "functions:/api/v1/events:create",
            "functions:/api/v1/events:update",
            "functions:/api/v1/events:delete",
            "functions:/tenant/v1:read",
            "functions:/tenant/v1:create",
            "functions:/tenant/v1:update",
            "functions:/tenant/v1:delete",
            "functions:/feedback/v1:read",
            "functions:/feedback/v1:create",
            "pages::read",
            "functions::read",
            "vector_stores:system:read",
            "functions:/v1/chat:read",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    fn compact_real_world_expected() -> Vec<String> {
        [
            "functions:/v1/users:create",
            "functions:/v1/users:update",
            "functions:/v1/users:delete",
            "users:me:read",
            "users:me:create",
            "users:me:update",
            "users:me:delete",
            "apitokens::mint",
            "apitokens::revoke",
            "vector_stores:system:read",
            "functions:/api/v1/vector_stores:create",
            "functions:/api/v1/vector_stores:update",
            "functions:/api/v1/vector_stores:delete",
            "functions:/api/v1/files:create",
            "functions:/api/v1/files:update",
            "functions:/api/v1/files:delete",
            "functions:/api/v1/search:create",
            "functions:/api/v1/search:update",
            "functions:/api/v1/search:delete",
            "functions:/api/v1/uploads:create",
            "functions:/api/v1/uploads:update",
            "functions:/api/v1/uploads:delete",
            "functions:/api/v1/ingest:create",
            "functions:/api/v1/ingest:update",
            "functions:/api/v1/ingest:delete",
            "functions:/api/v1/mcp:create",
            "functions:/api/v1/mcp:update",
            "functions:/api/v1/mcp:delete",
            "functions:/api/v1/events:create",
            "functions:/api/v1/events:update",
            "functions:/api/v1/events:delete",
            "functions:/tenant/v1:create",
            "functions:/tenant/v1:update",
            "functions:/tenant/v1:delete",
            "functions:/feedback/v1:create",
            "pages::read",
            "functions::read",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_compact_cases() {
        let cases: Vec<(Vec<String>, Vec<String>)> = vec![
            (strs(&[]), strs(&[])),
            (strs(&["x:/a:read"]), strs(&["x:/a:read"])),
            (strs(&["x:*:read", "x:/a:read", "x:/b:read"]), strs(&["x:*:read"])),
            (strs(&["x::read", "x:/a:read"]), strs(&["x::read"])),
            (strs(&["x:/a:all", "x:/a:read"]), strs(&["x:/a:all"])),
            (strs(&["pages:read", "pages::read", "pages:*:read"]), strs(&["pages:read"])),
            (strs(&["x:/a:read", "x:/a:read"]), strs(&["x:/a:read"])),
            (strs(&["admin", "admin", "email"]), strs(&["admin", "email"])),
            (strs(&["functions", "functions::read"]), strs(&["functions", "functions::read"])),
            (strs(&["functions::read", "vector_stores:system:read"]), strs(&["functions::read", "vector_stores:system:read"])),
            (strs(&["functions::read", "functions:/a:create"]), strs(&["functions::read", "functions:/a:create"])),
            (strs(&["x:/a:read", "x:/b:create"]), strs(&["x:/a:read", "x:/b:create"])),
        ];
        for (input, want) in cases {
            assert_eq!(Pattern::compact(&input), want, "input: {:?}", input);
        }
    }

    #[test]
    fn test_compact_real_world_array() {
        let input = compact_real_world_input();
        let got = Pattern::compact(&input);
        assert_eq!(got.len(), 37);
        assert_eq!(got, compact_real_world_expected());
        assert_eq!(input.len(), 49); // input not mutated
    }

    #[test]
    fn test_compact_idempotent() {
        let once = Pattern::compact(&compact_real_world_input());
        let twice = Pattern::compact(&once);
        assert_eq!(once, twice);
    }

    #[test]
    fn test_compact_preserves_authority() {
        let checker = EntitlementsChecker::new(vec![], "bearer".to_string());
        let input = compact_real_world_input();
        let compacted = Pattern::compact(&input);
        let probes: Vec<(&str, bool)> = vec![
            ("functions:/api/v1/files:read", true),
            ("functions:/api/v1/files:delete", true),
            ("billing::read", false),
        ];
        for (req, want) in probes {
            let reqs: Requirements =
                vec![HashMap::from([("bearer".to_string(), vec![req.to_string()])])];
            let ents_orig: Entitlements =
                HashMap::from([("bearer".to_string(), input.clone())]);
            let ents_comp: Entitlements =
                HashMap::from([("bearer".to_string(), compacted.clone())]);
            let orig = checker.verify(&ents_orig, &reqs);
            let comp = checker.verify(&ents_comp, &reqs);
            assert_eq!(orig, want, "original result for {req}");
            assert_eq!(orig, comp, "authority equivalence for {req}");
        }
    }

    fn reqs(scheme: &str, list: &[&str]) -> Requirements {
        let mut set = RequirementSet::new();
        set.insert(scheme.to_string(), list.iter().map(|s| s.to_string()).collect());
        vec![set]
    }

    fn ents(scheme: &str, list: &[&str]) -> Entitlements {
        let mut m = Entitlements::new();
        m.insert(scheme.to_string(), list.iter().map(|s| s.to_string()).collect());
        m
    }

    #[test]
    fn placeholder_recognition() {
        assert_eq!(Pattern::parse("vs:{vector_store_id}:read").placeholder(), Some("vector_store_id"));
        assert_eq!(Pattern::parse("vs:{a}:read").placeholder(), Some("a"));
        assert_eq!(Pattern::parse("vs:{}:read").placeholder(), None); // literal
        assert_eq!(Pattern::parse("vs:vs_alice:read").placeholder(), None);
        assert_eq!(Pattern::parse("vs:*:read").placeholder(), None);
        assert_eq!(Pattern::parse("opaque").placeholder(), None);
    }

    #[test]
    fn bind_requirements_substitutes_and_scopes() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &["vector_stores:{vector_store_id}:write"]);
        let mut b = Binding::new();
        b.insert("vector_store_id".to_string(), "vs_alice".to_string());

        let bound = ec.bind_requirements(&r, &b).unwrap();
        let held = ents("bearer", &["vector_stores:vs_alice:all"]);
        assert!(ec.verify(&held, &bound));

        let mut b2 = Binding::new();
        b2.insert("vector_store_id".to_string(), "vs_bob".to_string());
        let bound2 = ec.bind_requirements(&r, &b2).unwrap();
        assert!(!ec.verify(&held, &bound2), "vs_alice must not satisfy vs_bob");

        // A held wildcard still passes a bound requirement.
        assert!(ec.verify(&ents("bearer", &["vector_stores::all"]), &bound2));
    }

    #[test]
    fn bind_requirements_unbound_errors() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &["vector_stores:{vector_store_id}:write"]);
        assert!(matches!(
            ec.bind_requirements(&r, &Binding::new()),
            Err(BindError::UnboundPlaceholder(_))
        ));
    }

    #[test]
    fn bind_requirements_rejects_wildcard_bound_value() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &["vector_stores:{vector_store_id}:write"]);
        // "" and "*" are the wildcard spelling, not a concrete resourceName.
        // Binding one would widen the requirement to every store. "a:b"
        // contains ':', which would re-split the bound pattern into the wrong
        // shape when this port re-parses it (see bind_requirements).
        for v in ["", "*", "a:b"] {
            let mut b = Binding::new();
            b.insert("vector_store_id".to_string(), v.to_string());
            assert!(
                matches!(ec.bind_requirements(&r, &b), Err(BindError::InvalidBoundValue(_))),
                "binding to {v:?} should be rejected"
            );
        }
        // A legitimate value still binds.
        let mut ok = Binding::new();
        ok.insert("vector_store_id".to_string(), "vs_alice".to_string());
        assert!(ec.bind_requirements(&r, &ok).is_ok());
    }

    #[test]
    fn bind_requirements_no_placeholder_is_unchanged() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &["functions:/api/v1/files:read"]);
        assert_eq!(ec.bind_requirements(&r, &Binding::new()).unwrap(), r);
    }

    #[test]
    fn bind_requirements_multiple_and_superset() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &["vector_stores:{vector_store_id}:write", "files:{file_id}:read"]);
        let mut b = Binding::new();
        b.insert("vector_store_id".to_string(), "vs_alice".to_string());
        b.insert("file_id".to_string(), "file_1".to_string());
        b.insert("unused".to_string(), "ignored".to_string());

        let bound = ec.bind_requirements(&r, &b).unwrap();
        let held = ents("bearer", &["vector_stores:vs_alice:all", "files:file_1:read"]);
        assert!(ec.verify(&held, &bound));
    }

    #[test]
    fn held_side_placeholder_is_literal() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let held = ents("bearer", &["vector_stores:{vector_store_id}:all"]);
        assert!(
            !ec.verify(&held, &reqs("bearer", &["vector_stores:vs_alice:write"])),
            "a held-side placeholder must be literal text, not a wildcard"
        );
    }

    #[test]
    fn strict_rejects_wildcard_requirements() {
        let held = ents("bearer", &["vector_stores:vs_alice:all"]);

        // Strict off preserves existing behavior.
        let lax = EntitlementsChecker::new(vec![], "bearer".to_string());
        assert!(lax.verify(&held, &reqs("bearer", &["vector_stores:*:write"])));

        let strict = EntitlementsChecker::new(vec![], "bearer".to_string())
            .with_strict_requirements(true);
        assert!(!strict.verify(&held, &reqs("bearer", &["vector_stores:*:write"])));
        assert!(strict.verify(&held, &reqs("bearer", &["vector_stores:vs_alice:write"])));

        for s in ["vector_stores:*:write", "vector_stores::write", "vector_stores:write"] {
            assert!(
                matches!(
                    strict.bind_requirements(&reqs("bearer", &[s]), &Binding::new()),
                    Err(BindError::WildcardRequirement(_))
                ),
                "{s} should be rejected"
            );
        }

        // A wildcard requirement is illegal by SPELLING — a genuine wildcard
        // grant does not rescue it. (Parity with Go's
        // TestStrictRejectsWildcardRequirement.)
        assert!(
            !strict.verify(
                &ents("bearer", &["vector_stores::all"]),
                &reqs("bearer", &["vector_stores:*:write"])
            ),
            "a wildcard requirement is illegal regardless of the grant"
        );

        // Opaque and concrete requirements bind cleanly under strict.
        for s in ["vector_stores_create", "functions:/api/v1/files:read"] {
            assert!(
                strict.bind_requirements(&reqs("bearer", &[s]), &Binding::new()).is_ok(),
                "{s} should bind cleanly under strict"
            );
        }
    }

    #[test]
    fn strict_unbound_placeholder_fails_closed() {
        let strict = EntitlementsChecker::new(vec![], "bearer".to_string())
            .with_strict_requirements(true);
        let admin = ents("bearer", &["vector_stores::all"]);
        assert!(!strict.verify(&admin, &reqs("bearer", &["vector_stores:{vector_store_id}:write"])));
    }

    #[test]
    fn strict_wildcard_error_is_order_independent() {
        // Strict scans all requirements before resolving placeholders, so the
        // wildcard error wins regardless of position. A single interleaved pass
        // would return UnboundPlaceholder for the first ordering and
        // WildcardRequirement for the second — order-dependent, and drift from
        // the Go reference.
        let strict = EntitlementsChecker::new(vec![], "bearer".to_string())
            .with_strict_requirements(true);
        for list in [
            ["vector_stores:{vector_store_id}:write", "vector_stores:*:read"],
            ["vector_stores:*:read", "vector_stores:{vector_store_id}:write"],
        ] {
            assert!(
                matches!(
                    strict.bind_requirements(&reqs("bearer", &list), &Binding::new()),
                    Err(BindError::WildcardRequirement(_))
                ),
                "wildcard must win regardless of order: {list:?}"
            );
        }
    }

    #[test]
    fn wildcard_requirements_inventory() {
        let ec = EntitlementsChecker::new(vec![], "bearer".to_string());
        let r = reqs("bearer", &[
            "functions:/api/v1/ingest:read",
            "vector_stores:*:write",
            "apitokens:mint",
            "vector_stores:*:write",
            "vector_stores:{vector_store_id}:write",
            "vector_stores_create",
        ]);
        assert_eq!(
            ec.wildcard_requirements(&r),
            vec!["vector_stores:*:write".to_string(), "apitokens:mint".to_string()]
        );
        assert!(ec.wildcard_requirements(&reqs("bearer", &["users:me:read"])).is_empty());
    }

    #[test]
    fn validate_entitlement_well_formed() {
        for s in [
            "email",
            "admin",
            "pages:read",
            "pages::read",
            "apitokens::mint",
            "pages:*:read",
            "pages:/foo:all",
            "users:{}:read",
            "pages:a%3Ab:read",
            "pages:é:read",
        ] {
            assert_eq!(Pattern::validate_entitlement(s), Ok(()), "{s:?}");
        }
    }

    #[test]
    fn validate_entitlement_malformed() {
        use InvalidEntitlementReason::*;
        for (s, want) in [
            ("", Empty),
            (" pages:read", InvalidCharacter),
            ("pages:read\n", InvalidCharacter),
            ("pages: read", InvalidCharacter),
            ("a\tb", InvalidCharacter),
            ("a\u{0}b", InvalidCharacter),
            ("a\u{7f}b", InvalidCharacter),
            ("a\u{85}b", InvalidCharacter),
            ("pages:\u{a0}:read", InvalidCharacter),
            ("pages:a\u{3000}b:read", InvalidCharacter),
            ("pages:a\u{2028}b:read", InvalidCharacter),
            ("a:b:c:d", TooManySegments),
            ("pages:a:b:read", TooManySegments),
            (":::", TooManySegments),
            (":read", EmptyResource),
            (":x:read", EmptyResource),
            (":", EmptyResource),
            ("::", EmptyResource),
            ("users:", EmptyVerb),
            ("users::", EmptyVerb),
            ("users:*:", EmptyVerb),
            ("users:{id}:read", Placeholder),
            // Order: the first failing check is the one reported.
            ("a b:c:d:e", InvalidCharacter),
            (":x:y:z", TooManySegments),
            (":{id}:", EmptyResource),
            ("users:{id}:", EmptyVerb),
        ] {
            assert_eq!(
                Pattern::validate_entitlement(s),
                Err(InvalidEntitlementError { entitlement: s.to_string(), reason: want }),
                "{s:?}"
            );
        }
    }

    #[test]
    fn validate_entitlement_reason_codes_are_stable() {
        use InvalidEntitlementReason::*;
        assert_eq!(Empty.as_str(), "empty");
        assert_eq!(InvalidCharacter.as_str(), "invalid_character");
        assert_eq!(TooManySegments.as_str(), "too_many_segments");
        assert_eq!(EmptyResource.as_str(), "empty_resource");
        assert_eq!(EmptyVerb.as_str(), "empty_verb");
        assert_eq!(Placeholder.as_str(), "placeholder");
    }

    #[test]
    fn validate_entitlement_too_many_segments_points_at_encoding() {
        let err = Pattern::validate_entitlement("pages:a:b:read").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("percent-encode"), "{msg}");
        assert!(msg.contains("\"pages:a:b:read\""), "{msg}");
    }

    #[test]
    fn validate_requirement_allows_placeholders() {
        use InvalidEntitlementReason::*;
        for s in ["users:{id}:read", "roles:{key}:assign", "pages:read", "apitokens::mint", "users:{}:read", "vector_stores_create"] {
            assert_eq!(Pattern::validate_requirement(s), Ok(()), "{s:?}");
        }
        for (s, want) in [
            ("", Empty),
            ("users:{id }:read", InvalidCharacter),
            ("a:{b}:c:d", TooManySegments),
            (":{id}:read", EmptyResource),
            ("users:{id}:", EmptyVerb),
        ] {
            assert_eq!(
                Pattern::validate_requirement(s),
                Err(InvalidEntitlementError { entitlement: s.to_string(), reason: want }),
                "{s:?}"
            );
        }
    }

    // This port does not intern patterns, so there is no cache to bound. Parity
    // with the interning ports: an over-length pattern, and more distinct
    // patterns than their cache holds, verify exactly as short ones do.
    #[test]
    fn test_over_length_pattern_verifies() {
        let checker = EntitlementsChecker::new(vec![], "bearer".to_string());
        let long = format!("pages:{}:read", "a".repeat(512));
        let held: Entitlements = HashMap::from([("bearer".to_string(), vec![long.clone()])]);
        let req = |s: &str| -> Requirements { vec![HashMap::from([("bearer".to_string(), vec![s.to_string()])])] };
        assert!(checker.verify(&held, &req(&long)));
        assert!(!checker.verify(&held, &req("pages:other:read")));
        let wildcard: Entitlements = HashMap::from([("bearer".to_string(), vec!["pages::read".to_string()])]);
        assert!(checker.verify(&wildcard, &req(&long)));
    }

    #[test]
    fn test_many_distinct_patterns_verify() {
        let checker = EntitlementsChecker::new(vec![], "bearer".to_string());
        for i in 0..10_050 {
            let s = format!("pages:p{i}:write");
            let held: Entitlements = HashMap::from([("bearer".to_string(), vec![s.clone()])]);
            let ok: Requirements = vec![HashMap::from([("bearer".to_string(), vec![s])])];
            let other: Requirements = vec![HashMap::from([("bearer".to_string(), vec![format!("pages:p{i}:read")])])];
            assert!(checker.verify(&held, &ok));
            assert!(!checker.verify(&held, &other));
        }
    }
}
