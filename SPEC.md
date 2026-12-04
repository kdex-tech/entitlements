# Specification: kdex-entitlements

## Core Concept
`kdex-entitlements` is a language-agnostic entitlements checking library. It handles the verification of user entitlements against security requirements using a structured pattern matching system.

## Entitlement Pattern Forms
Entitlements and requirements can be represented in four forms:
- **Long Form**: `<resource>:<resourceName>:<verb>`
  - Matches a specific action on a specific resource instance.
  - Example: `pages:/foo:read`
- **Medium Form**: `<resource>::<verb>`
  - Shorthand for `<resource>:*:<verb>`.
  - Matches a specific action on all instances of a resource type.
  - Example: `pages::read`
- **Short Form**: `<resource>:<verb>`
  - Shorthand for `<resource>:*:<verb>`.
  - Matches a specific action on all instances of a resource type.
  - Example: `pages:read`
- **Contextual Form**: `<ctxResource>:<ctxName>@[<ctxResource>:<ctxName>@...]<resource>:<resourceName>:<verb>`
  - A long- or medium-form pattern scoped to the object(s) its resource lives in.
  - The context chain is ordered outermost first.
  - Example: `vector_stores:vs_x@tags:vis%3Amembers:read`, `vector_stores:vs_x@tags::read`, `tenants:t1@vector_stores:vs_x@tags:*:read`
  - See *Contexts* below.
- **Opaque Form**: `<string>`
  - A simple string that does not contain colons (or does not follow the pattern structure).
  - Matches only exactly.
  - Example: `admin`, `email`

### Contexts
A context names the object a resource instance lives in, so a grant can be scoped to one object (one store's tags) rather than applying deployment-wide.

**Parsing.** Split the string on `:` into segments `s[0..n-1]`:

| condition | parse |
|---|---|
| no `:` | opaque |
| `n` = 2 or 3 | short or long form. A `@` anywhere is ordinary text: `users:alice@example.com:read` is a long-form pattern. |
| `n` ≥ 4 and every middle segment `s[1..n-3]` contains `@` | contextual |
| `n` ≥ 4 otherwise | opaque |

For a contextual string:
- `s[0]` is the outermost context resource.
- Each middle segment splits at its **last** `@` into `<context name>@<next resource>`. A resource never contains `@`, so a context name may: `users:alice@x.com@docs:d1:read`.
- The next resource of the last middle segment is the pattern's resource. `s[n-2]` is its resourceName and `s[n-1]` its verb.

There is no contextual short form: `tags:read@vector_stores:vs_x` has three segments and is the long-form pattern with resourceName `read@vector_stores` and verb `vs_x`.

**Compatibility.** Versions before 0.7.0 parse every contextual string as opaque, so a contextual grant grants nothing to an older checker (it fails closed). Every string of at most three segments parses exactly as before.

**Context names** follow the resourceName rules on the **held** side: `*` or empty is a wildcard. On the **requirement** side a context wildcard never widens a match (see *Pattern Matching Rules*), and it is illegal under strict mode. A context name may be a `{placeholder}`.

### Wildcards
- `*` can be used as a `<resourceName>` to represent all instances of a resource.
- `all` can be used as a `<verb>` in an **entitlement** to represent all actions on a resource. A requirement for `read` is satisfied by an entitlement for `all`.

### Requirement Forms

Entitlement forms above describe what a caller **holds**. A **requirement** —
the thing a caller must satisfy — is additionally constrained:

- **Concrete**: `<resource>:<resourceName>:<verb>`. Satisfied by a held wildcard
  or an exact `resourceName` match.
- **Placeholder**: `<resource>:{<key>}:<verb>`. A hole that MUST be bound to a
  concrete value before verification. A `resourceName` is a placeholder iff it
  starts with `{`, ends with `}`, and is longer than two characters — so `{}` is
  a literal, not a placeholder. Binding substitutes the value and then matches
  the concrete result.
- **Opaque**: `<string>` with no colons (or not matching the pattern structure).
  Exact match only, and therefore never satisfied by a wildcard grant. This is
  the correct form for a context-less capability — one with no resource instance
  to name, such as "create a store".

**Wildcards are a held-side concept.** A `resourceName` of `*` or empty is
meaningful in an entitlement (it grants authority over the class) but is
ambiguous in a requirement, where it has historically meant both "substitute the
resource being addressed" and "authority over the class as a whole". Placeholders
now carry the former meaning, so strict mode rejects the latter spelling.

**Strict mode** (`WithStrictRequirements` / `with_strict_requirements` /
`withStrictRequirements`) rejects a requirement whose `resourceName` — or any
context name — is `*` or empty, including the short (`<resource>:<verb>`) and
medium (`<resource>::<verb>`) forms, which are wildcards by definition. It defaults to
**false**; a future major version defaults it to **true**. It never applies to
entitlements, where wildcards remain legal.

Held-side placeholders are meaningless and are treated as literal text.

### Binding

`bindRequirements(requirements, binding)` substitutes each placeholder
`resourceName` with its bound value and returns the rewritten requirements.

- A requirement set containing no placeholder is returned unchanged.
- A placeholder with no entry in `binding` is an **error** from
  `bindRequirements`, never a pass. This is the point of the form: an author who
  declares `{vector_store_id}` on a route whose enforcing layer supplies nothing
  gets a loud configuration error rather than a silent admit.

  **Corollary — only declare placeholders the enforcing layer can resolve.** A
  requirement is a contract with whoever verifies it, and a placeholder is a
  promise that that layer can supply the value. Some identities are resolvable
  only by a *different* layer: an API addressed by `file_id` may be checked
  against the file's owning store, a mapping that lives in the enforcer's data
  rather than in the request. No caller context closes that gap. Naming such an
  identity in a requirement makes `bindRequirements` fail every time, because
  the promise cannot be kept — the error is the contract working, not an
  obstacle to route around. Declare requirements the verifying layer can
  resolve; publish the rest through whatever channel your enforcing layer uses
  to advertise what a caller must hold, where nothing parses them and prose is
  fine.
- A placeholder bound to `""` or `*` is an **error**. Those are the wildcard
  spelling, not a concrete resource name: binding one would silently widen the
  requirement to the whole resource class. A binder that could not resolve a
  value must fail like an unbound placeholder rather than widen the gate.
- A placeholder bound to a value containing `:` is an **error**. Binding
  constructs the resulting pattern directly in Go and TypeScript, but Rust and
  Python have no pre-parsed type and must re-emit it as a string that is then
  re-parsed — a bound value with a `:` would re-split into the wrong shape
  there and silently become opaque, while Go/TypeScript would keep matching.
  Rejecting the colon in every port, rather than only fixing the two that
  re-parse, is what keeps `bindRequirements` producing identical results
  across all four.
- An unbound placeholder that reaches verification **without** passing through
  `bindRequirements` behaves by mode. With strict **off** (the default) it is an
  ordinary literal resource name: it fails to match a specific grant, but a held
  wildcard still matches it — this is the pre-existing behavior the default
  preserves. With strict **on** it matches nothing at all, which is the
  fail-closed backstop for a caller that skipped binding.
- Binding keys that match no placeholder are ignored, so a caller may pass a
  superset without knowing the requirement.
- Multiple distinct placeholders in one requirement set are permitted; each is
  bound by name. An unbound one among them still errors.
- Under strict mode, a wildcard `resourceName` or context name in a requirement
  is an error here.
- **Contexts.** Every placeholder in a requirement — its `resourceName` and each
  context name (`vector_stores:{vector_store_id}@tags:{tag}:read`) — is bound,
  under the same rules: unbound is an error, and `""`, `*`, a value
  containing `:`, or a value that is itself a `{placeholder}` is an error. The
  last keeps the ports identical: Go and TypeScript construct the bound pattern
  directly, so `{x}` would stay a literal, while Rust and Python re-parse it and
  would read a placeholder. A bound value may contain `@`; the last-`@` rule
  re-parses it correctly in the ports that re-emit strings.

Binding operates on whatever each port's verification consumes: the pre-parsed
type in Go and TypeScript, raw `Requirements` in Rust and Python (which parse
inline and have no pre-parsed type).

`wildcardRequirements(requirements)` returns the requirement strings whose
`resourceName` or any context name is a wildcard — the spellings strict mode
rejects outright.
Results are de-duplicated and in first-seen order.

It is a migration inventory, not a complete strict-mode pre-flight: strict also
rejects an unbound placeholder at verification time, which this query does not
report (a placeholder is the migration's destination, not a target). An empty
result means no requirement still uses a wildcard spelling.

It is a pure function so each consumer may log, count, or fail in its own
idiom. Use it to inventory what remains to migrate before enabling strict mode.

All language ports MUST produce identical results.

### Encoding
A `:` inside a resourceName or context name would be misread as a segment separator, so names are percent-encoded. The library never decodes or case-folds a name: matching compares bytes, so writers must produce the **canonical** encoding.

**Must-encode bytes:** `0x00–0x20`, `%` (0x25), `:` (0x3A), `{` (0x7B), `}` (0x7D), `0x7F`, and `0x80–0xFF`.

- `encodeResourceName(name)` writes each must-encode byte of the name's UTF-8 encoding as `%XX` with **upper-case** hex, and leaves every other byte raw, including `/`, `@` and `*`.
- A name that is exactly `*` encodes as `%2A`, so a literal name can never become a wildcard.
- The empty name has no encoding (it would be the wildcard spelling), and neither does a string that is not well-formed Unicode (it has no UTF-8 form, and mapping it to U+FFFD would let two names share one grant). `encodeResourceName` rejects both: Go returns `ErrInvalidResourceName`, Rust `InvalidResourceNameError`, Python raises `InvalidResourceNameError` (a `ValueError`), TypeScript throws `InvalidResourceNameError`.
- `isCanonicalResourceName(s)` is true iff `s` percent-decodes cleanly (every `%` is followed by two hex digits) to a non-empty, well-formed UTF-8 name and `encodeResourceName(decoded) == s`. So `vis%3Amembers` is canonical; `vis%3amembers` (lower-case hex), `a%2Fb` (over-encoded), `%FF` (not UTF-8), `""` and `*` (wildcards, not names) are not.

Go `EncodeResourceName` / `IsCanonicalResourceName`, Rust and Python `encode_resource_name` / `is_canonical_resource_name`, TypeScript `encodeResourceName` / `isCanonicalResourceName`. Validation enforces canonical encoding only on contextual strings (see *Validation*).

## Data Structures

### Entitlements
A map where keys are security schemes (e.g., "bearer", "oauth2") and values are lists of entitlement strings.
- Example: `{"bearer": ["pages:read", "books:all"], "oauth2": ["email"]}`

### Requirements
A list of maps representing alternative security requirement sets (OR'd). Within each map, all schemes and their associated requirement strings must be satisfied (AND'd).
- Example: `[{"bearer": ["pages:read"]}, {"oauth2": ["email"]}]` means (bearer has pages:read) OR (oauth2 has email).

## Verification Logic

### Pattern Matching Rules
1. **Exact Match**: If the entitlement string exactly matches the requirement string, it is satisfied.
2. **Opaque Match**: If either the entitlement or the requirement is in opaque form, only an exact match satisfies it.
3. **Structured Match**:
   - **Resource**: The resource type in the entitlement must match the resource type in the requirement.
   - **Verb**: The verb in the entitlement must match the verb in the requirement, OR the entitlement verb must be `all`.
   - **Resource Name**:
     - **Under strict mode**, a requirement resource name that is a wildcard
       (`*` or empty) or an unbound placeholder matches **nothing**. This check
       takes precedence over the entitlement-side wildcard rule below — a held
       wildcard does not rescue an illegal or unresolved requirement.
     - If the entitlement resource name is empty or `*`, it matches all resource names in requirements.
     - If the requirement resource name is empty or `*`, it matches all resource names in entitlements.
       **Deprecated**: this direction is what strict mode rejects. See *Requirement Forms*.
     - Otherwise, the resource names must match exactly.
   - **Context**: `contextCovers(contexts(E), contexts(R))` must hold (below).
     Under strict mode, a requirement with a wildcard or placeholder context
     name matches nothing, as for its resourceName.

#### Context coverage
One predicate decides context for both matching and dominance:

```
contextCovers(held, req):
  if held is empty: return true          # a context-less grant applies in every context
  j = 0
  for h in held:                         # held must be an ordered subsequence of req
    while j < len(req) and not pairCovers(h, req[j]): j++
    if j == len(req): return false
    j++
  return true

pairCovers(h, r) = h.resource == r.resource and (h.name is "*" or "" or h.name == r.name)
```

- A held grant with no context applies everywhere: `tags:*:read` satisfies `vector_stores:vs_x@tags:a:read`.
- A held contextual grant never satisfies a requirement with no context.
- A grant held on an enclosing object applies to everything inside it: `vector_stores:vs_x@tags:*:read` satisfies `tenants:t1@vector_stores:vs_x@tags:a:read`.
- A wildcard counts only on the held side, so a requirement context name `*` is satisfied only by a held wildcard context.

### Verification Flow
1. If requirements are empty, verification succeeds.
2. A requirement set (one map in the list) is satisfied if:
   - For every scheme in the requirement set:
     - The user has entitlements for that scheme.
     - EVERY requirement string for that scheme is satisfied by at least one of the user's entitlement strings for that same scheme.
3. The overall verification succeeds if ANY requirement set is satisfied.

### Attenuation (Dominance)

Attenuation is the inverse-direction check used when **minting a narrowed capability**: it decides whether a **held** entitlement is equal to or **broader than** a **requested** one, so a derived token can only reduce authority, never expand it. Unlike Pattern Matching (where a wildcard `<resourceName>` matches on **either** side), dominance honors a wildcard **only on the held side**.

A held entitlement `H` **dominates** a requested entitlement `R` if and only if:

1. `H` and `R` are the exact same string; or
2. both are in opaque form and are equal; or
3. both are in structured form and ALL of:
   - `resource(H) == resource(R)`, AND
   - `verb(H) == all` OR `verb(H) == verb(R)`, AND
   - `resourceName(H)` is a wildcard (`*` or empty) OR `resourceName(H) == resourceName(R)`, AND
   - `contextCovers(contexts(H), contexts(R))` (see *Context coverage*).

Mixed opaque/structured forms never dominate. A **specific** held grant does NOT dominate a **wildcard** request (e.g. `vector_stores:X:write` does not dominate `vector_stores:*:write` or `vector_stores::write`) — this is what prevents privilege escalation during minting. A **wildcard** held grant DOES dominate a specific request. A held verb of `all` dominates any requested verb; a requested verb of `all` is dominated only by a held verb of `all`.

`verifyAttenuation(held[], requested[])` returns the first requested entitlement not dominated by any held entitlement (or none / `null` if every requested entitlement is dominated).

All language ports MUST produce identical results: Go `Dominates` / `VerifyAttenuation`, Rust `Pattern::dominates` / `verify_attenuation`, Python `Pattern.dominates` / `verify_attenuation`, TypeScript `dominates` / `verifyAttenuation`.

### Compaction

Compaction prunes an entitlement **array** to the minimal set that grants the
same authority. It is the array-normalization counterpart to attenuation: use it
to shrink a caller's grant list before minting a narrowed token, persisting it,
or embedding it in a claim.

`Compact(entitlements[])` returns the subset with every entry removed that is
**strictly dominated** by another entry (some other entry dominates it and it
does not dominate that entry back), plus exact and equivalent-form duplicates
(e.g. `pages:read`, `pages::read`, and `pages:*:read` collapse to one). It is
defined purely in terms of the dominance relation above — never request-time
matching — so a wider grant (`functions::read`) prunes the narrower ones it
covers (`functions:/api/v1/files:read`) but never the reverse.

Guarantees:
- **Authority-preserving (lossless).** The compacted array authorizes exactly
  the same requests as the input; no wider scope is ever synthesized.
- **Order-preserving.** Survivors appear in first-seen order, with their
  original strings unchanged.
- **Idempotent.** `Compact(Compact(x))` equals `Compact(x)`.

Opaque and malformed scopes collapse only by exact equality, consistent with
dominance.

All language ports MUST produce identical results: Go `Compact`, Rust
`Pattern::compact`, Python `compact`, TypeScript `compact`.

### Validation

Verification parses leniently on purpose: a string with too many `:`-separated
segments becomes an opaque scope, and an empty resource or verb yields a pattern
that can never match. That is the right behavior on the hot path, but it means a
malformed grant is stored without complaint and then silently grants nothing (or
something unintended). `validateEntitlement(s)` is the strict, checker-independent
check a **writer** runs before storing a **held** entitlement — for example an
admin-authored role, a mint request, or configured extra grants.

A held entitlement is well-formed if and only if it is one of:
- an **opaque** scope: no `:`;
- `<resource>:<verb>`;
- `<resource>:<resourceName>:<verb>` (an empty `resourceName` is legal:
  `apitokens::mint` is the medium form);
- a **contextual** form (see *Contexts*).

The checks run in this order, and the first failure is reported. Each failure has
a stable **reason code**, identical in every port, so a caller can return it in a
400 body:

| order | reason code | rejected when |
|---|---|---|
| 1 | `empty` | `s` is the empty string |
| 2 | `invalid_character` | `s` contains a character with Unicode general category `Cc` (control), a character with the Unicode `White_Space` property, or is not well-formed Unicode (invalid UTF-8, or an unpaired surrogate) |
| 3 | `too_many_segments` | `s` has more than 3 `:`-separated segments and is not contextual. A `:` inside a name must be percent-encoded (see *Encoding*) |
| 4 | `invalid_context` | contextual only: the outermost context resource is empty or contains `@`, a context name is empty (use `*` for any), or an intermediate context resource is empty |
| 5 | `empty_resource` | a structured form has an empty `resource` (`:read`, `:x:read`, `vector_stores:vs_x@:a:read`) |
| 6 | `empty_verb` | a structured form has an empty `verb` (`users:`, `users:*:`) |
| 7 | `placeholder` | the `resourceName`, or any context name, is a `{placeholder}` (as defined in *Requirement Forms*; `{}` is a literal and stays legal) |
| 8 | `non_canonical_encoding` | contextual only: a name is not canonically encoded (see *Encoding*). Checked: the `resourceName` unless it is a wildcard, and each context name unless it is `*`. `validateRequirement` skips placeholder names |

Strings of at most three segments get no new rejections in 0.7.0.

A held `{placeholder}` is rejected because placeholders are a requirement-side
concept: on the held side it is literal text (see *Requirement Forms*), so a stored
`users:{id}:read` grants nothing a caller could address — and against a caller that
skipped binding, it would literally match an unbound requirement `users:{id}:read`.
Either way it is a mistake, not a grant.

Validation does not judge meaning: a wildcard `resourceName` (`*` or empty) and
the verb `all` are legal, because they are meaningful held-side grants.

`validateRequirement(s)` is the same check for a **requirement** string, such as
an entry of an OpenAPI `security` block or of an operation extension that
declares requirements. It runs the same checks, in the same order, with the same
reason codes, except that a `{placeholder}` `resourceName` or context name is
legal: on the requirement side it is the hole `bindRequirements` fills. The
`placeholder` reason is therefore never reported by `validateRequirement`. Go
`ValidateRequirement`, Rust `Pattern::validate_requirement`, Python
`validate_requirement`, TypeScript `validateRequirement`.

Go `ValidateEntitlement` (returns `*InvalidEntitlementError`, which also matches
`errors.Is(err, ErrInvalidEntitlement)`), Rust `Pattern::validate_entitlement`
(returns `Result<(), InvalidEntitlementError>`), Python `validate_entitlement`
(raises `InvalidEntitlementError`, a `ValueError`), TypeScript
`validateEntitlement` (throws `InvalidEntitlementError`). Each error carries the
offending entitlement string and its reason code.

### Anonymous Entitlements
An `EntitlementsChecker` can be configured with a list of "anonymous" patterns. These patterns are automatically granted to callers **only when the caller's `Entitlements` map is empty** (no schemes present, or every scheme's list is empty). They are applied under the `defaultScheme`. An authenticated caller — one who passes any entitlements at all — does **not** receive the anonymous bag.

### Base Entitlements
An `EntitlementsChecker` can additionally be configured with a list of "base" patterns via a builder-style setter (`WithBaseEntitlements` / `with_base_entitlements` / `withBaseEntitlements`). Base patterns are applied under the `defaultScheme` to **every** caller — authenticated or anonymous — and form a floor of grants that every request receives. Calling the setter again replaces the previous list.

Use anonymous entitlements for grants that should only widen the unauthenticated surface. Use base entitlements for grants that should always apply regardless of caller identity.

### Resource-Specific Verification
A specialized verification that automatically adds an "identity requirement" for a specific resource instance:
- Identity Requirement: `<resource>:<encodedResourceName>:<verb>` (default verb is `read`).
- User must satisfy this identity requirement AND the provided additional requirements.
- The identity never carries a context. A `resource`, `resourceName` or `verb` containing `:` is rejected (Go returns an error, TypeScript throws, Rust and Python deny): joined into the identity it would re-split into another shape, and since 0.7.0 possibly into a contextual pattern on a different resource type (`files` + `a@secrets:prod` would read as `secrets:prod` in context `files:a`).

## Implementation Requirements
- **Performance**: Implementations should prioritize performance, potentially using pattern interning/caching and pre-parsing of entitlements and requirements.
  - Patterns can be caller-supplied, so interning is bounded by entry count (10,000) **and** key length (512, in the port's native string unit: bytes in Go, UTF-16 code units in TypeScript): a longer pattern is parsed uncached. Once the cache is full, a miss parses uncached without taking an exclusive lock. Parse results are identical whether cached or not. (Go and TypeScript intern; Rust and Python parse on every call and need no bound.)
- **Coverage**: Maintain >80% test coverage.
- **Concurrency**: The entitlements checker should be thread-safe for concurrent verification calls.
- **Parse once, verify many**: Every port exposes a pre-parsed entitlements bag (Go `ParseEntitlements` / `VerifyParsedEntitlements`, Rust `parse_entitlements` / `verify_parsed_entitlements`, Python `parse_entitlements` / `verify_parsed_entitlements`, TypeScript `parseEntitlements` / `verifyParsedEntitlements`), so a caller checking many requirements against one caller parses the bag once.

## Conformance
`conformance/contextual.json` is normative. Every port runs every row of it — matching, dominance, compaction, binding, the wildcard inventory, validation, encoding, the canonical check and resource-specific verification — and must produce the expected result. A disagreement between this document and the vectors is a bug in one of them; fix both together.
