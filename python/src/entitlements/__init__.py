from typing import Dict, List, Optional, Tuple
import dataclasses
import enum
import unicodedata

# Types
SecurityScheme = str
Entitlements = Dict[SecurityScheme, List[str]]
RequirementSet = Dict[SecurityScheme, List[str]]
Requirements = List[RequirementSet]


class BindError(Exception):
    """Base class for bind_requirements failures."""


class UnboundPlaceholderError(BindError):
    """A requirement declared a {placeholder} the binding does not resolve.
    An unbound placeholder is an error, never a pass."""


class WildcardRequirementError(BindError):
    """Strict mode: a requirement's resourceName is a wildcard. Wildcards are
    meaningful only on the held side; as a requirement the spelling is
    ambiguous. Use a {placeholder} for the resource being addressed, or an
    opaque scope for a context-less capability."""


class InvalidBoundValueError(BindError):
    """A placeholder was bound to "", "*", or a value containing ':'. "" and
    "*" are the wildcard spelling, not a concrete resource name: binding one
    would silently widen the requirement to the whole resource class. A ':' is
    rejected because this port has no pre-parsed type and must re-emit the
    bound pattern as a string that gets re-parsed — a value containing ':'
    would re-split into the wrong shape there, while Go/TypeScript (which
    construct the pattern directly) would not; rejecting it here keeps all
    four ports identical. A binder that could not resolve a value must fail
    like an unbound placeholder rather than widen the gate or diverge across
    ports."""



class InvalidResourceNameError(ValueError):
    """Raised by `encode_resource_name` for a name with no canonical encoding:
    the empty name, which would encode to the wildcard spelling, and a string
    that is not well-formed Unicode (a lone surrogate), which has no UTF-8
    form."""


class InvalidEntitlementReason(str, enum.Enum):
    """A stable, cross-port code naming why `validate_entitlement` rejected a
    string. The values are a contract (SPEC.md, Validation) — callers may put
    them in a 400 body — so never change one."""
    EMPTY = "empty"
    INVALID_CHARACTER = "invalid_character"
    TOO_MANY_SEGMENTS = "too_many_segments"
    INVALID_CONTEXT = "invalid_context"
    EMPTY_RESOURCE = "empty_resource"
    EMPTY_VERB = "empty_verb"
    PLACEHOLDER = "placeholder"
    NON_CANONICAL_ENCODING = "non_canonical_encoding"


class InvalidEntitlementError(ValueError):
    """Raised by `validate_entitlement`. Carries the offending string
    (`entitlement`) and why (`reason`)."""

    def __init__(self, entitlement: str, reason: InvalidEntitlementReason):
        self.entitlement = entitlement
        self.reason = reason
        super().__init__(
            f"invalid entitlement {entitlement!r}: "
            f"{_INVALID_ENTITLEMENT_DETAIL[reason]} ({reason.value})"
        )


_INVALID_ENTITLEMENT_DETAIL = {
    InvalidEntitlementReason.EMPTY: "must not be empty",
    InvalidEntitlementReason.INVALID_CHARACTER:
        "must not contain whitespace or control characters",
    InvalidEntitlementReason.TOO_MANY_SEGMENTS:
        "more than 3 ':'-separated segments outside the contextual form; "
        "percent-encode any ':' inside a name (see encode_resource_name)",
    InvalidEntitlementReason.INVALID_CONTEXT:
        "context must be <resource>:<name>@ with a non-empty resource and name; "
        "use * for any name",
    InvalidEntitlementReason.EMPTY_RESOURCE: "resource must not be empty",
    InvalidEntitlementReason.EMPTY_VERB: "verb must not be empty",
    InvalidEntitlementReason.PLACEHOLDER:
        "a {placeholder} resourceName is literal text in a held entitlement; "
        "grant the concrete resourceName or a wildcard",
    InvalidEntitlementReason.NON_CANONICAL_ENCODING:
        "a name in a contextual entitlement must be canonically encoded; "
        "see encode_resource_name",
}

# The Unicode White_Space property. Python exposes no property lookup (and
# str.isspace uses a different definition), so it is spelled out to keep this
# port identical to the others. The set has been stable since Unicode 6.3.
_WHITE_SPACE = frozenset(
    [chr(c) for c in range(0x09, 0x0E)]
    + [chr(c) for c in (0x20, 0x85, 0xA0, 0x1680)]
    + [chr(c) for c in range(0x2000, 0x200B)]
    + [chr(c) for c in (0x2028, 0x2029, 0x202F, 0x205F, 0x3000)]
)


def _is_invalid_char(c: str) -> bool:
    # Cc: control; Cs: an unpaired surrogate (not well-formed Unicode).
    return c in _WHITE_SPACE or unicodedata.category(c) in ("Cc", "Cs")


def _placeholder_key(name: Optional[str]) -> Optional[str]:
    """The binding key when `name` has the form "{key}", else None. "{}" is a
    literal, not a placeholder."""
    if name is not None and len(name) > 2 and name.startswith("{") and name.endswith("}"):
        return name[1:-1]
    return None


def _is_wildcard(name: Optional[str]) -> bool:
    return name in ("*", "")


@dataclasses.dataclass(frozen=True)
class PatternContext:
    """One link of a contextual pattern's chain: the object its resource lives
    in (SPEC.md, Contexts). Chains are ordered outermost first."""
    resource: str
    name: str


def _split_contexts(parts: List[str]) -> Optional[Tuple[Tuple[PatternContext, ...], str]]:
    """Recognizes the contextual form. `parts` is the string split on ':' and
    has at least 4 entries. Returns the context chain and the pattern's own
    resource, or None when some middle segment has no '@' (then the string
    stays opaque). Each middle segment splits at its LAST '@': a resource never
    contains '@', so a context name may."""
    middles = parts[1:-2]
    if not all("@" in seg for seg in middles):
        return None
    contexts = []
    ctx_resource = parts[0]
    for seg in middles:
        name, _, nxt = seg.rpartition("@")
        contexts.append(PatternContext(resource=ctx_resource, name=name))
        ctx_resource = nxt
    return tuple(contexts), ctx_resource


def _context_covers(held: Tuple[PatternContext, ...], req: Tuple[PatternContext, ...]) -> bool:
    """Whether a held context chain covers a required one: held must be an
    ordered subsequence of req, pair by pair (SPEC.md, Context coverage). A
    context-less held grant covers every context; a contextual one never
    covers a context-less requirement. A wildcard context name counts on the
    held side only."""
    j = 0
    for h in held:
        while j < len(req) and not _pair_covers(h, req[j]):
            j += 1
        if j == len(req):
            return False
        j += 1
    return True


def _pair_covers(h: PatternContext, r: PatternContext) -> bool:
    """A wildcard context name counts on the held side only."""
    return h.resource == r.resource and (_is_wildcard(h.name) or h.name == r.name)


@dataclasses.dataclass(frozen=True)
class Pattern:
    """Represents a parsed entitlement or requirement pattern. `contexts` is
    the context chain of a contextual pattern, outermost first; empty for
    every other form."""
    resource: Optional[str] = None
    name: Optional[str] = None
    verb: Optional[str] = None
    opaque: Optional[str] = None
    contexts: Tuple[PatternContext, ...] = ()

    @classmethod
    def parse(cls, s: str) -> "Pattern":
        parts = s.split(":")
        if len(parts) == 3:
            return cls(resource=parts[0], name=parts[1], verb=parts[2])
        elif len(parts) == 2:
            return cls(resource=parts[0], name="*", verb=parts[1])
        elif len(parts) >= 4:
            # Contextual when every middle segment carries an '@', else opaque
            # (too many colons), exactly as before contexts existed.
            split = _split_contexts(parts)
            if split is not None:
                contexts, resource = split
                return cls(resource=resource, name=parts[-2], verb=parts[-1], contexts=contexts)
        return cls(opaque=s)

    @property
    def placeholder(self) -> Optional[str]:
        """The binding key when this pattern's resourceName has the form
        "{key}", else None. "{}" is a literal, not a placeholder. Meaningful
        only on the requirement side; held-side placeholders are literal text.
        Context-name placeholders are not reported here; use
        `has_placeholder` to ask whether the pattern has any placeholder.
        """
        return _placeholder_key(self.name)

    @property
    def is_wildcard_name(self) -> bool:
        """Whether this pattern's resourceName is a wildcard. Note `parse` maps
        the short form (<resource>:<verb>) to name="*". Context names are not
        considered; `has_wildcard_name` is the check strict mode uses."""
        return self.opaque is None and _is_wildcard(self.name)

    @property
    def has_wildcard_name(self) -> bool:
        """Whether the resourceName or any context name is a wildcard: the
        requirement spellings strict mode rejects."""
        return self.is_wildcard_name or any(_is_wildcard(c.name) for c in self.contexts)

    @property
    def has_placeholder(self) -> bool:
        """Whether the resourceName or any context name is a {placeholder}."""
        return self.placeholder is not None or any(
            _placeholder_key(c.name) is not None for c in self.contexts
        )

    def _render(self) -> str:
        """Re-emits a structured pattern as its string form, contexts included."""
        prefix = "".join(f"{c.resource}:{c.name}@" for c in self.contexts)
        return f"{prefix}{self.resource}:{self.name}:{self.verb}"

    def satisfies(self, required: "Pattern") -> bool:
        # Both opaque: must match exactly
        if self.opaque is not None and required.opaque is not None:
            return self.opaque == required.opaque
        
        # Mixed: no match unless strings are identical (unlikely given parse)
        if (self.opaque is not None) != (required.opaque is not None):
            return False

        # Structured:
        # Resource must match
        if self.resource != required.resource:
            return False
        
        # Verb must match exactly or entitlement is "all"
        if self.verb != required.verb and self.verb != "all":
            return False
        
        # Name must match exactly, or either is a wildcard
        if self.name != required.name and self.name not in ("*", "") and required.name not in ("*", ""):
            return False

        # Context: the held chain must cover the required one. Unlike the
        # resourceName rule above, a wildcard counts on the held side only.
        return _context_covers(self.contexts, required.contexts)

    def dominates(self, requested: "Pattern") -> bool:
        """Reports whether this pattern (as a HELD entitlement) is equal to or
        BROADER than `requested`. This is the predicate for attenuation
        (minting a token that carries a subset of the caller's authority).
        Unlike `satisfies` (request-time matching), a wildcard resourceName is
        honored ONLY on the held side: a specific grant cannot dominate a
        wildcard request, so a mint can never broaden authority.

        Opaque scopes dominate only by exact match.
        """
        # Both opaque: must match exactly
        if self.opaque is not None and requested.opaque is not None:
            return self.opaque == requested.opaque

        # Mixed: never dominates
        if (self.opaque is not None) != (requested.opaque is not None):
            return False

        # Resource type must match.
        if self.resource != requested.resource:
            return False

        # Verb: held "all" dominates any; otherwise verbs must match. A
        # requested "all" is NOT dominated by a specific held verb.
        if self.verb != "all" and self.verb != requested.verb:
            return False

        # resourceName: a wildcard is honored ONLY on the held side.
        if not _is_wildcard(self.name) and self.name != requested.name:
            return False

        # Context: held must cover the requested chain.
        return _context_covers(self.contexts, requested.contexts)


def verify_attenuation(held: List[str], requested: List[str]) -> Optional[str]:
    """Returns `None` when every requested entitlement is dominated by at
    least one held entitlement. Otherwise returns the first requested
    entitlement (as its original string) that no held entitlement dominates.
    """
    held_patterns = [Pattern.parse(h) for h in held]
    for req in requested:
        req_pattern = Pattern.parse(req)
        if not any(h.dominates(req_pattern) for h in held_patterns):
            return req
    return None


def compact(entitlements: List[str]) -> List[str]:
    """Returns the subset of `entitlements` with every entry removed that is
    strictly dominated by another entry, or that is an exact / equivalent-form
    duplicate (e.g. "pages:read", "pages::read", "pages:*:read" collapse to the
    first-seen one). The result grants exactly the same authority as the input;
    survivors keep their original strings and their first-seen order.

    Built purely on `Pattern.dominates`, so it can never drift from attenuation.
    Opaque and malformed scopes collapse only by exact equality.
    """
    patterns = [Pattern.parse(e) for e in entitlements]
    survivors: List[str] = []
    survivor_patterns: List[Pattern] = []
    for i, ep in enumerate(patterns):
        strictly_dominated = any(
            j != i and op.dominates(ep) and not ep.dominates(op)
            for j, op in enumerate(patterns)
        )
        if strictly_dominated:
            continue
        if any(sp.dominates(ep) and ep.dominates(sp) for sp in survivor_patterns):
            continue
        survivors.append(entitlements[i])
        survivor_patterns.append(ep)
    return survivors


_HEX = "0123456789ABCDEF"


def _must_encode(b: int) -> bool:
    """The canonical must-encode byte set: controls and space, '%', ':', '{',
    '}', DEL, and every non-ASCII byte."""
    return b <= 0x20 or b in (0x25, 0x3A, 0x7B, 0x7D) or b >= 0x7F


def _encode_bytes(data: bytes) -> str:
    return "".join(
        f"%{_HEX[b >> 4]}{_HEX[b & 0x0F]}" if _must_encode(b) else chr(b) for b in data
    )


def encode_resource_name(name: str) -> str:
    """Returns the canonical encoding of a resourceName or context name
    (SPEC.md, Encoding): each must-encode byte of the name's UTF-8 form becomes
    %XX with upper-case hex, and every other byte, including '/', '@' and '*',
    stays raw. A name that is exactly "*" encodes as "%2A", so a literal can
    never become a wildcard. Raises InvalidResourceNameError for the empty
    name and for a string that is not well-formed Unicode.

    The library never decodes a name: matching compares bytes, so every writer
    of a grant or requirement must produce this form.
    """
    if name == "":
        raise InvalidResourceNameError("resource name must be non-empty")
    if name == "*":
        return "%2A"
    try:
        data = name.encode("utf-8")
    except UnicodeEncodeError as e:
        raise InvalidResourceNameError(f"resource name {name!r} is not well-formed Unicode") from e
    return _encode_bytes(data)


def is_canonical_resource_name(s: str) -> bool:
    """Whether `s` is exactly what `encode_resource_name` produces for some
    name: it percent-decodes cleanly to a non-empty, well-formed UTF-8 name and
    re-encodes to itself. A wildcard ("*" or "") is not a name, so it is not
    canonical; "%2A" is."""
    try:
        raw = s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    decoded = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] != 0x25:
            decoded.append(raw[i])
            i += 1
            continue
        pair = raw[i + 1:i + 3]
        if len(pair) != 2 or not all(c in b"0123456789abcdefABCDEF" for c in pair):
            return False
        decoded.append(int(pair, 16))
        i += 3
    try:
        return encode_resource_name(bytes(decoded).decode("utf-8")) == s
    except (UnicodeDecodeError, InvalidResourceNameError):
        return False


def validate_entitlement(s: str) -> None:
    """Raises InvalidEntitlementError unless `s` is a well-formed HELD
    entitlement: an opaque scope (no ':'), <resource>:<verb>,
    <resource>:<resourceName>:<verb>, or the contextual form. Reports the first
    failed check, in this order: empty; a control (Cc) or White_Space
    character, or an unpaired surrogate; more than 3 segments and not
    contextual; an invalid context; an empty resource; an empty verb; a
    {placeholder} resourceName or context name; a non-canonical name in a
    contextual form. An empty resourceName stays legal ("apitokens::mint"), as
    do wildcards and the verb "all". Strings of at most 3 segments get no new
    rejections in 0.7.0.

    `Pattern.parse` is deliberately lenient: a malformed string becomes an
    opaque scope or a pattern that never matches. This is the strict
    counterpart for a writer that accepts entitlements from a person or from
    configuration and must reject them before they are stored.

    A held {placeholder} is rejected because it is literal text on the held
    side: it grants nothing a caller can address, and against a caller that
    skipped bind_requirements it would literally match the unbound requirement.
    """
    _validate(s, allow_placeholder=False)


def validate_requirement(s: str) -> None:
    """validate_entitlement for a REQUIREMENT string: the same checks, in the
    same order, with the same reason codes, except that a {placeholder}
    resourceName or context name is legal -- on the requirement side it is the
    hole
    bind_requirements fills. Use it to check a requirement declared in
    configuration before relying on it."""
    _validate(s, allow_placeholder=True)


def _validate(s: str, allow_placeholder: bool) -> None:
    def invalid(reason: InvalidEntitlementReason) -> InvalidEntitlementError:
        return InvalidEntitlementError(s, reason)

    if s == "":
        raise invalid(InvalidEntitlementReason.EMPTY)
    if any(_is_invalid_char(c) for c in s):
        raise invalid(InvalidEntitlementReason.INVALID_CHARACTER)

    if ":" not in s:
        return
    parts = s.split(":")
    if len(parts) > 3:
        split = _split_contexts(parts)
        if split is None:
            raise invalid(InvalidEntitlementReason.TOO_MANY_SEGMENTS)
        reason = _validate_contextual(parts, split[0], split[1], allow_placeholder)
        if reason is not None:
            raise invalid(reason)
        return
    if parts[0] == "":
        raise invalid(InvalidEntitlementReason.EMPTY_RESOURCE)
    if parts[-1] == "":
        raise invalid(InvalidEntitlementReason.EMPTY_VERB)
    if not allow_placeholder and len(parts) == 3 and Pattern.parse(s).placeholder is not None:
        raise invalid(InvalidEntitlementReason.PLACEHOLDER)


def _validate_contextual(
    parts: List[str],
    contexts: Tuple[PatternContext, ...],
    resource: str,
    allow_placeholder: bool,
) -> Optional[InvalidEntitlementReason]:
    """Checks 4-8 of SPEC.md, Validation, on a contextual string."""
    if parts[0] == "" or "@" in parts[0]:
        return InvalidEntitlementReason.INVALID_CONTEXT
    for i, c in enumerate(contexts):
        if c.name == "" or (i > 0 and c.resource == ""):
            return InvalidEntitlementReason.INVALID_CONTEXT
    if resource == "":
        return InvalidEntitlementReason.EMPTY_RESOURCE
    resource_name = parts[-2]
    if parts[-1] == "":
        return InvalidEntitlementReason.EMPTY_VERB
    if not allow_placeholder and (
        _placeholder_key(resource_name) is not None
        or any(_placeholder_key(c.name) is not None for c in contexts)
    ):
        return InvalidEntitlementReason.PLACEHOLDER

    def is_placeholder(name: str) -> bool:
        return allow_placeholder and _placeholder_key(name) is not None

    if (
        not _is_wildcard(resource_name)
        and not is_placeholder(resource_name)
        and not is_canonical_resource_name(resource_name)
    ):
        return InvalidEntitlementReason.NON_CANONICAL_ENCODING
    if any(
        c.name != "*" and not is_placeholder(c.name) and not is_canonical_resource_name(c.name)
        for c in contexts
    ):
        return InvalidEntitlementReason.NON_CANONICAL_ENCODING
    return None


class ParsedEntitlements:
    """A caller's entitlements, parsed once for reuse across many
    `EntitlementsChecker.verify_parsed_entitlements` calls."""

    __slots__ = ("_patterns",)

    def __init__(self, patterns: Dict[SecurityScheme, List[Pattern]]):
        self._patterns = patterns


class EntitlementsChecker:
    """Patterns are parsed on every call and never interned, so caller-supplied
    strings cannot pin memory or contend on a lock (SPEC.md, Performance)."""

    def __init__(self, anonymous_entitlements: Optional[List[str]] = None, default_scheme: str = "bearer"):
        self._anonymous_patterns: List[Pattern] = [
            Pattern.parse(s) for s in (anonymous_entitlements or [])
        ]
        self._base_patterns: List[Pattern] = []
        self.default_scheme = default_scheme
        self._strict_requirements = False

    def with_base_entitlements(self, patterns: List[str]) -> "EntitlementsChecker":
        """Sets the base entitlements: patterns that apply to every caller
        (authenticated or anonymous) under the default scheme. Unlike
        anonymous_entitlements (which apply only when the caller's
        entitlements map is empty), base entitlements form a floor of
        grants that every request receives.

        Replaces any previously set base entitlements. Returns self for
        chaining. Intended for use during checker construction; not safe
        for concurrent mutation with verify calls in flight.
        """
        self._base_patterns = [Pattern.parse(s) for s in patterns]
        return self

    def with_strict_requirements(self, strict: bool) -> "EntitlementsChecker":
        """Rejects wildcard resourceNames on the requirement side. Never affects
        entitlements, where wildcards remain meaningful.

        When enabled, bind_requirements raises WildcardRequirementError (the
        loud path) and verify treats both a wildcard requirement and an unbound
        placeholder as unsatisfiable (a fail-closed backstop for callers that
        skip binding).

        Defaults to False; a future major version will default it to True.
        Returns self for chaining.
        """
        self._strict_requirements = strict
        return self

    def bind_requirements(self, requirements: Requirements, binding: Dict[str, str]) -> Requirements:
        """Substitutes every {placeholder} resourceName with its value from
        `binding`, returning the rewritten requirements. Sets containing no
        placeholder are returned unchanged.

        Raises UnboundPlaceholderError if a placeholder has no entry in
        `binding` — an unbound placeholder is an error, never a pass. Keys that
        match no placeholder are ignored, so a caller may pass a superset.
        Raises WildcardRequirementError under strict mode for a wildcard
        requirement.
        """
        # Strict scans EVERY requirement before any placeholder is resolved, so a
        # wildcard is reported deterministically no matter where it sits in the
        # list. Mirrors the Go reference. A single interleaved pass would make the
        # raised error depend on item order: ["x:{id}:write", "x:*:read"] would
        # raise UnboundPlaceholderError, and the same list reversed would raise
        # WildcardRequirementError — cross-port drift.
        if self._strict_requirements:
            for req_set in requirements:
                for entries in req_set.values():
                    for s in entries:
                        if Pattern.parse(s).has_wildcard_name:
                            raise WildcardRequirementError(
                                f"wildcard resourceName is not allowed in requirement {s!r}"
                            )

        out: Requirements = []
        for req_set in requirements:
            new_set: RequirementSet = {}
            for scheme, entries in req_set.items():
                new_entries: List[str] = []
                for s in entries:
                    p = Pattern.parse(s)
                    if not p.has_placeholder:
                        new_entries.append(s)
                        continue
                    bound = dataclasses.replace(
                        p,
                        name=self._bind_name(p.name, binding, s),
                        contexts=tuple(
                            PatternContext(c.resource, self._bind_name(c.name, binding, s))
                            for c in p.contexts
                        ),
                    )
                    new_entries.append(bound._render())
                new_set[scheme] = new_entries
            out.append(new_set)
        return out

    @staticmethod
    def _bind_name(name: str, binding: Dict[str, str], s: str) -> str:
        key = _placeholder_key(name)
        if key is None:
            return name
        if key not in binding:
            raise UnboundPlaceholderError(
                f"unbound placeholder {key!r} in requirement {s!r}"
            )
        v = binding[key]
        # "" and "*" are the wildcard spelling, not concrete names: binding one
        # would widen the requirement to the whole class. ":" is rejected too:
        # this port has no pre-parsed type and must re-emit the bound pattern
        # as a string, which Pattern.parse then re-splits on ":" — a bound
        # value containing one would re-split into the wrong shape and the
        # pattern would silently become opaque, diverging from Go/TypeScript,
        # which construct the pattern directly and never re-split it.
        # Rejecting the colon here is what keeps all four ports identical. A
        # bound "@" is fine: the last-"@" rule re-parses it. Fail like an
        # unbound placeholder in every case.
        if v in ("", "*") or ":" in v or _placeholder_key(v) is not None:
            raise InvalidBoundValueError(
                f"bound value must not be empty, a wildcard, or "
                f"contain ':': {key!r} bound to {v!r} in "
                f"requirement {s!r}"
            )
        return v

    def wildcard_requirements(self, requirements: Requirements) -> List[str]:
        """Returns the requirement strings whose resourceName is a wildcard —
        the spellings strict mode rejects outright. De-duplicated, first-seen
        order.

        It is a migration inventory, not a complete strict-mode pre-flight:
        strict also rejects an unbound placeholder at verification time, which
        this query does not report (a placeholder is the migration's
        destination, not a target). An empty result means no requirement still
        uses a wildcard spelling.

        It is a pure query so a caller may log, count, or fail in its own
        idiom. Use it to inventory what remains to migrate before enabling
        with_strict_requirements.
        """
        out: List[str] = []
        for req_set in requirements:
            for entries in req_set.values():
                for s in entries:
                    if Pattern.parse(s).has_wildcard_name and s not in out:
                        out.append(s)
        return out

    def parse_entitlements(self, user_entitlements: Entitlements) -> ParsedEntitlements:
        """Parses a caller's entitlements once, for reuse across many
        verify_parsed_entitlements calls (e.g. one per protected tag)."""
        return ParsedEntitlements({
            scheme: [Pattern.parse(e) for e in entries]
            for scheme, entries in user_entitlements.items()
        })

    def verify(self, user_entitlements: Entitlements, requirements: Requirements) -> bool:
        if not requirements:
            return True
        return self.verify_parsed_entitlements(self.parse_entitlements(user_entitlements), requirements)

    def verify_parsed_entitlements(self, entitlements: ParsedEntitlements, requirements: Requirements) -> bool:
        """verify against entitlements already parsed by parse_entitlements."""
        if not requirements:
            return True

        parsed = entitlements._patterns
        is_anonymous = not parsed or all(not v for v in parsed.values())

        for req_set in requirements:
            if self._verify_set(parsed, req_set, is_anonymous):
                return True
        return False

    def _verify_set(
        self,
        user_patterns: Dict[SecurityScheme, List[Pattern]],
        req_set: RequirementSet,
        is_anonymous: bool,
    ) -> bool:
        for scheme, required_patterns in req_set.items():
            user_list_present = scheme in user_patterns
            has_fallback = scheme == self.default_scheme and (
                bool(self._base_patterns)
                or (is_anonymous and bool(self._anonymous_patterns))
            )
            if not user_list_present and not has_fallback:
                return False

            user_list = user_patterns.get(scheme, [])
            for req_str in required_patterns:
                req_p = Pattern.parse(req_str)
                # Strict backstop for callers that skip bind_requirements: a
                # wildcard requirement is an illegal spelling and an unbound
                # placeholder was never resolved. Both are unsatisfiable rather
                # than silently admitted — a held wildcard would match either.
                if self._strict_requirements and (
                    req_p.has_placeholder or req_p.has_wildcard_name
                ):
                    return False
                satisfied = (
                    any(p.satisfies(req_p) for p in user_list)
                    or (
                        scheme == self.default_scheme
                        and any(p.satisfies(req_p) for p in self._base_patterns)
                    )
                    or (
                        scheme == self.default_scheme
                        and is_anonymous
                        and any(p.satisfies(req_p) for p in self._anonymous_patterns)
                    )
                )
                if not satisfied:
                    return False
        return True

    def verify_resource(
        self,
        user_entitlements: Entitlements,
        resource: str,
        name: str,
        verb: str,
        additional_requirements: Optional[Requirements] = None
    ) -> bool:
        # The identity is assembled as "<resource>:<name>:<verb>", so a ':' in
        # any part would re-split it into another shape: before 0.7.0 an opaque
        # string that matched nothing, and since then possibly a contextual
        # pattern on a different resource type ("files" + "a@secrets:prod"
        # reads as secrets:prod in context files:a). Such a part, or an empty
        # resource or name, is denied, as Go and TypeScript reject it with an
        # error.
        if not resource or not name or any(":" in part for part in (resource, name, verb)):
            return False
        identity_req = f"{resource}:{name}:{verb}"

        if not additional_requirements:
            return self.verify(user_entitlements, [{self.default_scheme: [identity_req]}])

        combined: Requirements = []
        for req_set in additional_requirements:
            # Copy each list too: appending to the caller's list would grow
            # their requirements on every call.
            new_set = {scheme: list(entries) for scheme, entries in req_set.items()}
            new_set.setdefault(self.default_scheme, []).append(identity_req)
            combined.append(new_set)

        return self.verify(user_entitlements, combined)
