# Contextual Entitlements (v0.7.0) Design

**Issue:** [kdex-tech/entitlements#8](https://github.com/kdex-tech/entitlements/issues/8)
**Asked by:** knowdb #991 (KGSt protected tags)
**Decided:** 2026-11-01, by the maintainer

## Problem

A grant names a resource instance, but not the object that instance lives in. knowdb protects files with tags (`vis:members`), and a flat grant `tags:vis%3Amembers:read` applies in every store of a deployment. Two stores that give one tag different meanings can't be granted separately, and a narrowed token can't carry a tag grant for one store only.

## Decision

An entitlement may carry a **context**: one or more `<resource>:<name>` pairs, placed before the resource and each ending in `@`. It's a small step toward relationship-based access control.

```
vector_stores:vs_x@tags:vis%3Amembers:read     one tag, in store vs_x
vector_stores:vs_x@tags::read                  every tag in store vs_x (medium form)
tenants:t1@vector_stores:vs_x@tags:*:read      a chain: tenant t1, then store vs_x
tags:*:read                                    no context: every tag, every store
```

Context-first was chosen over a verb suffix (`tags:*:read@vector_stores:vs_x`) for two reasons:
- A sorted grant list puts each object's own grant directly above the grants scoped to it, because `:` (0x3A) sorts before `@` (0x40).
- Chains parse with no extra encoding.

### Compatibility rule

A new encoding must **fail closed on every released parser**, and every string that is valid today must keep its meaning. This is the maintainer's rule; strict "purely additive" was considered and relaxed to it.

- Released parsers (0.4.0–0.6.0, all four ports) read four or more `:` segments as an opaque scope, which matches only an identical string. A contextual grant therefore grants nothing on an older enforcer.
- Every valid grant today has at most three segments, and those parse exactly as before.
- **Rust API change:** `Pattern::Structured` gains a `contexts` field. Cargo treats a 0.x minor bump as breaking, and knowdb (the only Rust consumer) doesn't construct or destructure `Pattern`.

## Grammar and parsing

Split the string on `:` into segments `s[0..n-1]`.

| condition | parse |
|---|---|
| no `:` | opaque (unchanged) |
| n = 2 or 3 | flat pattern (unchanged). A `@` anywhere is ordinary text: `users:alice@example.com:read` is flat. |
| n ≥ 4 and every middle segment `s[1..n-3]` contains `@` | **contextual** |
| n ≥ 4 otherwise | opaque (unchanged) |

For a contextual string:
- `s[0]` is the outermost context resource.
- Each middle segment `s[i]` (1 ≤ i ≤ n-3) splits at its **last** `@` into `name_i @ next_resource`. A context resource never contains `@`, so a context name may: `users:alice@x.com@docs:d1:read`.
- The `next_resource` of the last middle segment is the base resource. `s[n-2]` is the resourceName and `s[n-1]` the verb.
- The result is a context chain `[(resource, name), …]`, ordered outermost first, plus the usual `resource`, `resourceName` and `verb`.

**There is no contextual short form.** `tags:read@vector_stores:vs_x` has three segments and is the flat pattern it is today: resource `tags`, name `read@vector_stores`, verb `vs_x`.

## Matching

One predicate serves request-time matching and dominance:

```
contextCovers(held, req):
  if held is empty: return true          # a context-less grant applies everywhere
  j = 0
  for h in held:                         # held must be an ordered subsequence of req
    while j < len(req) and not pairCovers(h, req[j]): j++
    if j == len(req): return false
    j++
  return true

pairCovers(h, r) = h.resource == r.resource and (isWildcardName(h.name) or h.name == r.name)
```

Taking the earliest match at each step is enough to decide whether `held` embeds in `req`.

- **Request time:** held `H` satisfies requirement `R` iff the existing base rules match (resource, verb with `all`, resourceName with wildcards) **and** `contextCovers(H.contexts, R.contexts)`.
- **A scoped `H` never satisfies a context-less `R`**, because `contextCovers` fails when `req` is empty.
- **Requirement-side context wildcards never widen.** A requirement context name `*` matches only a held `*` (by equality, or by a held wildcard). This is unlike the deprecated requirement-side resourceName wildcard; nothing existing depends on it, so the new syntax starts fail-closed.
- **Strict mode:** a requirement whose resourceName **or any context name** is a wildcard (`*` or empty) or an unbound placeholder matches nothing.
- The exact-raw fast path stays, but the strict backstop runs first, as it does today.
- `VerifyResource*` identity requirements carry no context. A `:` in the resource, resourceName or verb is rejected, so a name like `a@secrets:prod` can't turn the identity into a contextual check on another resource type (quad fix).

## Placeholders and binding

- Any context name may be a placeholder: `vector_stores:{vector_store_id}@tags:{tag}:read`.
- `bindRequirements` binds every placeholder in a pattern (context names and resourceName), with the existing errors:
  - an unbound placeholder → unbound-placeholder error;
  - a value of `""`, `*`, containing `:`, or shaped like a `{placeholder}` → invalid-bound-value error.
- A bound value containing `@` is legal. Ports that re-emit strings (Rust, Python) re-parse it correctly because of the last-`@` rule.
- Under strict mode, binding rejects a requirement with a wildcard resourceName or any wildcard context name that isn't a placeholder (wildcard-requirement error). The check runs before binding, so the reported error doesn't depend on order.
- `wildcardRequirements` reports a requirement if its resourceName or any of its context names is a wildcard and not a placeholder.

## Dominance and compaction

`H` dominates `R` iff the existing base dominance holds **and** `contextCovers(H.contexts, R.contexts)`. Wildcards count on the held side only, which is already how `pairCovers` works. Compaction is defined on dominance and needs no change of its own.

## Validation

`validateEntitlement` and `validateRequirement` accept the contextual form. The checks run in this order; codes marked *new* are new:

| order | code | contextual string rejected when |
|---|---|---|
| 1 | `empty` | (unchanged) |
| 2 | `invalid_character` | (unchanged) |
| 3 | `too_many_segments` | n ≥ 4 and not contextual (unchanged meaning) |
| 4 | `invalid_context` *(new)* | `s[0]` is empty or contains `@`; any context name is empty (use `*`); any intermediate context resource is empty |
| 5 | `empty_resource` | the base resource is empty |
| 6 | `empty_verb` | the verb is empty |
| 7 | `placeholder` | held side only: the resourceName or any context name is a `{placeholder}` |
| 8 | `non_canonical_encoding` *(new)* | a name isn't canonical. Names checked: the resourceName unless it is a wildcard; each context name unless it is `*`; on the requirement side, placeholders are skipped |

Flat and opaque strings get no new rejections.

## Canonical encoding

**Must-encode bytes:** `0x00–0x20`, `%` (0x25), `:` (0x3A), `{` (0x7B), `}` (0x7D), `0x7F`, `0x80–0xFF`.

- `encodeResourceName(name)` takes the name's UTF-8 bytes and writes each must-encode byte as `%XX` with **upper-case** hex. Every other byte stays raw, including `/`, `@` and `*`.
- A name that is exactly `*` encodes as `%2A`, so a literal can't become a wildcard.
- The empty name and ill-formed Unicode have no encoding; the encoder rejects them (quad fix: `""` would otherwise mint the medium-form wildcard).
- `isCanonicalResourceName(s)` is true iff `s` percent-decodes cleanly to a non-empty, well-formed UTF-8 name and `encodeResourceName(decoded) == s`. So `*` and `""` are not canonical (wildcards aren't names), `%2A` is, `%3a` isn't, `%FF` isn't, and the over-encoded `%2F` isn't.
- Matching stays a byte comparison: no decoding and no case folding.
- `url.PathEscape` is removed from the SPEC's advice, because it doesn't escape `:`.

Port names: Go `EncodeResourceName` / `IsCanonicalResourceName`; Rust and Python `encode_resource_name` / `is_canonical_resource_name`; TypeScript `encodeResourceName` / `isCanonicalResourceName`.

## Parse once, verify many (Rust and Python)

Go and TypeScript already expose `ParseEntitlements` / `VerifyParsedEntitlements`. Rust and Python gain the same:
- Rust `EntitlementsChecker::parse_entitlements(&self, &Entitlements) -> ParsedEntitlements` and `verify_parsed_entitlements(&self, &ParsedEntitlements, &Requirements) -> bool`.
- Python `parse_entitlements(...) -> ParsedEntitlements` and `verify_parsed_entitlements(...)`.
- `verify` delegates to them.

## Conformance

One shared vector file, `conformance/contextual.json`, is run by a test in every port. It's the executable contract for parsing, matching, dominance, compaction, binding, inventory, validation and encoding, and it also pins the flat and opaque behaviour that must not change.

## Out of scope (follow-ups in other repos)

- kdex-crds: an optional `context` on KDexRoleBinding.
- kdex-host-manager: emit each bound role's grants under the binding's context at mint time.
- knowdb: move its requirement to `vector_stores:{vector_store_id}@tags:{tag}:read` once it depends on 0.7.0.
