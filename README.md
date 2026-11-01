# entitlements
A simple entitlments checking library

### Requirement forms

A requirement — what a caller must satisfy — may additionally be:

- **Placeholder**: `vector_stores:{vector_store_id}:write` — a hole bound to a
  concrete value at check time via `bindRequirements`, where unbound is an
  error, never a pass. (`{}` is a literal, not a placeholder.) Skip binding
  with strict off, though, and an unbound placeholder reaching verification is
  just a literal resourceName — a held wildcard still matches it.
- **Opaque**: `vector_stores_create` — a context-less capability, matched
  exactly and therefore never satisfied by a wildcard grant.

Wildcards (`*` or empty) are a **held-side** concept. As a requirement the
spelling is ambiguous, and `withStrictRequirements(true)` rejects it. Strict
defaults to **false**; use `wildcardRequirements()` to inventory the wildcard
spellings that still need migrating before enabling it.

Binding a placeholder to `""` or `*` is an error — those are the wildcard
spelling, not a concrete resource name, so binding one would widen the
requirement to the whole class.

### Contextual entitlements

A grant can be scoped to the object its resource lives in. The context comes
first, as one or more `<resource>:<name>@` pairs:

```
vector_stores:vs_x@tags:vis%3Amembers:read     one tag, in store vs_x
vector_stores:vs_x@tags::read                  every tag in store vs_x
tenants:t1@vector_stores:vs_x@tags:*:read      a chain: tenant t1, then store vs_x
tags:*:read                                    no context: every tag, every store
```

- A grant with no context applies in every context.
- A contextual grant never satisfies a requirement with no context.
- A grant held on an enclosing object applies to everything inside it.
- Wildcard context names count on the held side only.

Requirements bind contexts like any other placeholder:
`vector_stores:{vector_store_id}@tags:{tag}:read`. Releases before 0.7.0 parse a
contextual string as opaque, so a contextual grant fails closed on an older
checker. See `SPEC.md` → *Contexts*.

### Encoding names

The library compares names byte for byte and never decodes them, so every
writer must use the canonical encoding. Call `encodeResourceName(name)` (Go
`EncodeResourceName`, Rust and Python `encode_resource_name`). It percent-encodes
`%`, `:`, `{`, `}`, whitespace, control characters and non-ASCII bytes with
upper-case hex, and leaves `/` and `@` raw. `isCanonicalResourceName(s)` checks a
name. See `SPEC.md` → *Encoding*.

### Parse once, verify many

To check many requirements against one caller (for example one per protected
tag), parse the caller's entitlements once with `parseEntitlements` and call
`verifyParsedEntitlements` for each requirement. Go, Rust, Python and
TypeScript all provide both.

### Validating held entitlements

Verification parses leniently, so a malformed grant (`a:b:c:d`, `:x:read`,
`users:*:`) is stored without complaint and then silently grants nothing.
Anything that accepts entitlements from a person or from configuration should
call `validateEntitlement(s)` (Go `ValidateEntitlement`, Rust
`Pattern::validate_entitlement`, Python `validate_entitlement`) before storing
them. It rejects an empty string, whitespace or control characters, more than 3
`:`-separated segments outside the contextual form (percent-encode a `:` inside
a name), an invalid context, an empty resource or verb, a held `{placeholder}`
name, and a non-canonical name in a contextual grant. Each rejection carries a
stable reason code (`empty`, `invalid_character`, `too_many_segments`,
`invalid_context`, `empty_resource`, `empty_verb`, `placeholder`,
`non_canonical_encoding`) that is identical in every port, so it can go
straight into a 400 body. `validateRequirement(s)` is the same check for a
requirement string, where a `{placeholder}` name is legal. See `SPEC.md` →
*Validation*.
