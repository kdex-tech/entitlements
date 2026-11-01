# Contextual Entitlements (v0.7.0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an entitlement name the object its resource lives in (`vector_stores:vs_x@tags:vis%3Amembers:read`), in all four ports. Also ship a canonical resource-name encoder and bring the parse-once API to Rust and Python.

**Architecture:** Contextual strings have four or more `:` segments, and every middle segment carries an `@`. Every released parser reads such a string as opaque, so it fails closed there. Each port's parser grows a context chain on its structured pattern. One predicate, `contextCovers` (held chain is an ordered subsequence of the requirement chain, with wildcards on the held side only), is ANDed into both request-time matching and dominance, so compaction follows for free. A shared JSON vector file is the executable contract; every port runs it.

**Tech Stack:** Go (`go/`, module `github.com/kdex-tech/entitlements/go`, testify); Rust (`rust/`, crate `kdex-entitlements`, edition 2024, `serde_json` already a dependency); Python (`python/`, src layout `src/entitlements/`, pytest, ruff); TypeScript (`typescript/`, ESM, vitest, eslint, `@types/node`).

**Spec:** `docs/superpowers/specs/2026-11-01-contextual-entitlements-design.md`
**Issue:** [kdex-tech/entitlements#8](https://github.com/kdex-tech/entitlements/issues/8)

## Global Constraints

- `SPEC.md` is the contract and changes first. All four ports MUST produce identical results on `conformance/contextual.json`.
- Compatibility: a string with at most 3 segments, or with 4+ segments where some middle segment lacks `@`, parses, matches, dominates and validates **exactly as in 0.6.0**. If a pre-existing test has to change to pass, that's a design violation. The one exception is the mechanical `contexts` field added to Rust `Pattern::Structured` literals.
- The hot path must not pay for contexts on flat strings: detect a context only after splitting yields 4+ segments.
- Context names follow resourceName wildcard rules on the held side (`*` or empty is a wildcard). A requirement-side context wildcard never widens a match.
- Under strict mode, a requirement with a wildcard or placeholder in its resourceName **or any context name** is unsatisfiable.
- New stable reason codes: `invalid_context`, `non_canonical_encoding`. Existing codes and their order are unchanged.
- Must-encode bytes: `0x00–0x20`, `0x25 %`, `0x3A :`, `0x7B {`, `0x7D }`, `0x7F`, `0x80–0xFF`, as upper-case `%XX`. The whole-name `*` becomes `%2A`.
- Version **0.7.0** (`VERSION` file). Don't tag: the quad runs before the release tag.
- Lint clean: `make lint` at the repo root (golangci-lint, `cargo clippy -- -D warnings`, ruff, eslint).

## Review Focus

1. **`@` inside a context name or a bound value** (emails): the last-`@` split must round-trip through Rust and Python string re-emission. Vectors `bind/email-context-value` and `match/email-context-name`.
2. **A requirement-side context wildcard under non-strict mode** must not let a specific held context satisfy it. Vector `match/requirement-context-wildcard-does-not-widen`.
3. **4+ segments where only some middle segments carry `@`** must stay opaque at match time and stay `too_many_segments` at validation. Vectors `match/partial-at-is-opaque` and `validate/partial-at`.
4. **Strict mode with a held string byte-identical to an unbound contextual requirement** must still deny: the strict backstop runs before the exact-raw fast path. Vector `match/strict-exact-raw-placeholder`.
5. **Non-ASCII and control characters in the encoder**: TypeScript and Python must encode UTF-8 bytes, not UTF-16 code units or code points. Vectors `encode` rows `café`, `\t` and `\u007f`.

---

### Task 1: The contract: `SPEC.md`, design doc and conformance vectors

**Files:**
- Modify: `SPEC.md` (sections *Entitlement Pattern Forms*, *Requirement Forms*, *Binding*, *Encoding*, *Pattern Matching Rules*, *Attenuation*, *Validation*)
- Create: `conformance/contextual.json`
- Add: `docs/superpowers/specs/2026-11-01-contextual-entitlements-design.md` (already written; commit it)

**Interfaces:**
- Produces: `conformance/contextual.json`, with the schema below, consumed by the runners in Tasks 2–6.

- [ ] **Step 1: Update `SPEC.md`**

Port the design doc's *Grammar and parsing*, *Matching*, *Placeholders and binding*, *Dominance and compaction*, *Validation* and *Canonical encoding* sections into the matching SPEC sections, as normative text:
- Add a **Contextual Form** bullet under *Entitlement Pattern Forms*.
- Replace the one-line *Encoding* section (drop `url.PathEscape`).
- Add the two reason codes to the validation table, at positions 4 and 8.
- Add a closing *Conformance* paragraph naming `conformance/contextual.json` as normative.

- [ ] **Step 2: Write `conformance/contextual.json`**

Schema:
- **`match`:** run with a checker built with no anonymous patterns, default scheme `bearer` and the row's `strict` flag. Entitlements are `{"bearer": held}` and requirements `[{"bearer": [requirement]}]`.
- **`dominates`:** run as `verifyAttenuation([held], [requested])` is ok.
- **`bind`:** run `bindRequirements([{"bearer": [requirement]}], binding)` with the row's `strict` flag. Either `expect` holds the single bound requirement string, or `error` is one of `unbound_placeholder` | `invalid_bound_value` | `wildcard_requirement`.
- **`validate`:** `entitlement` and `requirement` hold the expected reason code for `validateEntitlement` / `validateRequirement`, or `null` for valid.

```json
{
  "version": 1,
  "match": [
    {"name": "flat-held-satisfies-contextual", "held": ["tags:*:read"], "requirement": "vector_stores:vs_x@tags:vis%3Amembers:read", "strict": false, "expect": true},
    {"name": "flat-held-satisfies-contextual-strict", "held": ["tags:*:read"], "requirement": "vector_stores:vs_x@tags:vis%3Amembers:read", "strict": true, "expect": true},
    {"name": "scoped-same-store", "held": ["vector_stores:vs_x@tags::read"], "requirement": "vector_stores:vs_x@tags:vis%3Amembers:read", "strict": true, "expect": true},
    {"name": "scoped-other-store", "held": ["vector_stores:vs_y@tags::read"], "requirement": "vector_stores:vs_x@tags:vis%3Amembers:read", "strict": false, "expect": false},
    {"name": "scoped-never-satisfies-contextless", "held": ["vector_stores:vs_x@tags:*:read"], "requirement": "tags:vis%3Amembers:read", "strict": false, "expect": false},
    {"name": "held-context-wildcard", "held": ["vector_stores:*@tags:*:read"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": true, "expect": true},
    {"name": "requirement-context-wildcard-does-not-widen", "held": ["vector_stores:vs_x@tags:*:read"], "requirement": "vector_stores:*@tags:a:read", "strict": false, "expect": false},
    {"name": "requirement-context-wildcard-equal-nonstrict", "held": ["vector_stores:*@tags:*:read"], "requirement": "vector_stores:*@tags:a:read", "strict": false, "expect": true},
    {"name": "requirement-context-wildcard-strict", "held": ["vector_stores:*@tags:*:read"], "requirement": "vector_stores:*@tags:a:read", "strict": true, "expect": false},
    {"name": "ancestor-chain", "held": ["vector_stores:vs_x@tags:*:read"], "requirement": "tenants:t1@vector_stores:vs_x@tags:a:read", "strict": true, "expect": true},
    {"name": "chain-order-matters", "held": ["vector_stores:vs_x@tenants:t1@tags:*:read"], "requirement": "tenants:t1@vector_stores:vs_x@tags:a:read", "strict": false, "expect": false},
    {"name": "held-chain-longer", "held": ["tenants:t1@vector_stores:vs_x@tags:*:read"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": false, "expect": false},
    {"name": "context-resource-type-must-match", "held": ["buckets:vs_x@tags:*:read"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": false, "expect": false},
    {"name": "email-context-name", "held": ["users:alice@example.com@docs:*:read"], "requirement": "users:alice@example.com@docs:d1:read", "strict": true, "expect": true},
    {"name": "email-context-name-other-user", "held": ["users:alice@example.com@docs:*:read"], "requirement": "users:bob@example.com@docs:d1:read", "strict": false, "expect": false},
    {"name": "context-verb-all", "held": ["vector_stores:vs_x@tags::all"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": true, "expect": true},
    {"name": "context-base-resource-mismatch", "held": ["vector_stores:vs_x@files:*:read"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": false, "expect": false},
    {"name": "empty-held-context-name-is-wildcard", "held": ["vector_stores:@tags:*:read"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": false, "expect": true},
    {"name": "strict-unbound-context-placeholder", "held": ["vector_stores:*@tags:*:read"], "requirement": "vector_stores:{vector_store_id}@tags:a:read", "strict": true, "expect": false},
    {"name": "nonstrict-unbound-context-placeholder", "held": ["vector_stores:*@tags:*:read"], "requirement": "vector_stores:{vector_store_id}@tags:a:read", "strict": false, "expect": true},
    {"name": "strict-exact-raw-placeholder", "held": ["vector_stores:{vs}@tags:a:read"], "requirement": "vector_stores:{vs}@tags:a:read", "strict": true, "expect": false},
    {"name": "legacy-email-resource-name", "held": ["users:*:read"], "requirement": "users:alice@example.com:read", "strict": false, "expect": true},
    {"name": "legacy-many-segments-opaque", "held": ["vector_stores:*:all"], "requirement": "vector_stores:vs_x:tags:a:read", "strict": false, "expect": false},
    {"name": "legacy-four-segments-exact", "held": ["a:b:c:d"], "requirement": "a:b:c:d", "strict": false, "expect": true},
    {"name": "partial-at-is-opaque", "held": ["tenants:*@vector_stores::all"], "requirement": "tenants:t1@vector_stores:vs_x:a:read", "strict": false, "expect": false},
    {"name": "short-form-with-at-is-flat", "held": ["tags:read@vector_stores:vs_x"], "requirement": "vector_stores:vs_x@tags:a:read", "strict": false, "expect": false}
  ],
  "dominates": [
    {"name": "flat-dominates-scoped", "held": "tags:*:read", "requested": "vector_stores:vs_x@tags:a:read", "expect": true},
    {"name": "scoped-not-dominates-flat", "held": "vector_stores:vs_x@tags:*:read", "requested": "tags:a:read", "expect": false},
    {"name": "held-context-wildcard", "held": "vector_stores:*@tags:*:read", "requested": "vector_stores:vs_x@tags:a:read", "expect": true},
    {"name": "requested-context-wildcard", "held": "vector_stores:vs_x@tags:*:read", "requested": "vector_stores:*@tags:a:read", "expect": false},
    {"name": "specific-not-dominates-wildcard-name", "held": "vector_stores:vs_x@tags:a:read", "requested": "vector_stores:vs_x@tags:*:read", "expect": false},
    {"name": "ancestor", "held": "vector_stores:vs_x@tags:*:read", "requested": "tenants:t1@vector_stores:vs_x@tags:a:read", "expect": true},
    {"name": "held-chain-longer", "held": "tenants:t1@vector_stores:vs_x@tags:*:read", "requested": "vector_stores:vs_x@tags:a:read", "expect": false},
    {"name": "verb-all", "held": "vector_stores:vs_x@tags::all", "requested": "vector_stores:vs_x@tags:a:read", "expect": true},
    {"name": "requested-all", "held": "vector_stores:vs_x@tags:a:read", "requested": "vector_stores:vs_x@tags:a:all", "expect": false},
    {"name": "legacy-opaque-exact", "held": "a:b:c:d", "requested": "a:b:c:d", "expect": true},
    {"name": "legacy-opaque-not-structured", "held": "vector_stores:*:all", "requested": "vector_stores:vs_x:tags:a:read", "expect": false}
  ],
  "compact": [
    {"name": "flat-prunes-scoped", "input": ["vector_stores:vs_x@tags:a:read", "tags:*:read", "vector_stores:vs_x@tags::read"], "expect": ["tags:*:read"]},
    {"name": "equivalent-forms-collapse", "input": ["vector_stores:vs_x@tags::read", "vector_stores:vs_x@tags:*:read", "vector_stores:vs_y@tags:a:read"], "expect": ["vector_stores:vs_x@tags::read", "vector_stores:vs_y@tags:a:read"]},
    {"name": "ancestor-prunes-descendant", "input": ["vector_stores:vs_x@tags:*:read", "tenants:t1@vector_stores:vs_x@tags:a:read"], "expect": ["vector_stores:vs_x@tags:*:read"]}
  ],
  "bind": [
    {"name": "context-and-name", "requirement": "vector_stores:{vector_store_id}@tags:{tag}:read", "binding": {"vector_store_id": "vs_x", "tag": "vis%3Amembers"}, "strict": true, "expect": "vector_stores:vs_x@tags:vis%3Amembers:read"},
    {"name": "email-context-value", "requirement": "users:{user}@docs:{doc}:read", "binding": {"user": "alice@example.com", "doc": "d1"}, "strict": true, "expect": "users:alice@example.com@docs:d1:read"},
    {"name": "no-placeholder-unchanged", "requirement": "vector_stores:vs_x@tags:a:read", "binding": {}, "strict": true, "expect": "vector_stores:vs_x@tags:a:read"},
    {"name": "nonstrict-context-wildcard-kept", "requirement": "vector_stores:*@tags:{tag}:read", "binding": {"tag": "a"}, "strict": false, "expect": "vector_stores:*@tags:a:read"},
    {"name": "unbound-context", "requirement": "vector_stores:{vector_store_id}@tags:a:read", "binding": {}, "strict": false, "error": "unbound_placeholder"},
    {"name": "context-bound-to-wildcard", "requirement": "vector_stores:{vector_store_id}@tags:a:read", "binding": {"vector_store_id": "*"}, "strict": false, "error": "invalid_bound_value"},
    {"name": "context-bound-to-empty", "requirement": "vector_stores:{vector_store_id}@tags:a:read", "binding": {"vector_store_id": ""}, "strict": false, "error": "invalid_bound_value"},
    {"name": "context-bound-with-colon", "requirement": "vector_stores:{vector_store_id}@tags:a:read", "binding": {"vector_store_id": "a:b"}, "strict": false, "error": "invalid_bound_value"},
    {"name": "strict-context-wildcard", "requirement": "vector_stores:*@tags:{tag}:read", "binding": {"tag": "a"}, "strict": true, "error": "wildcard_requirement"},
    {"name": "strict-name-wildcard-with-context", "requirement": "vector_stores:{vs}@tags::read", "binding": {"vs": "vs_x"}, "strict": true, "error": "wildcard_requirement"}
  ],
  "wildcard_requirements": [
    {"name": "context-aware-inventory", "requirements": ["vector_stores:*@tags:a:read", "vector_stores:{vs}@tags:a:read", "vector_stores:vs_x@tags::read", "vector_stores:vs_x@tags:a:read", "vector_stores:*@tags:a:read"], "expect": ["vector_stores:*@tags:a:read", "vector_stores:vs_x@tags::read"]}
  ],
  "validate": [
    {"name": "contextual-long", "input": "vector_stores:vs_x@tags:vis%3Amembers:read", "entitlement": null, "requirement": null},
    {"name": "contextual-medium", "input": "vector_stores:vs_x@tags::read", "entitlement": null, "requirement": null},
    {"name": "context-wildcard", "input": "vector_stores:*@tags:*:read", "entitlement": null, "requirement": null},
    {"name": "chain", "input": "tenants:t1@vector_stores:vs_x@tags:a:read", "entitlement": null, "requirement": null},
    {"name": "email-context", "input": "users:alice@example.com@docs:d1:read", "entitlement": null, "requirement": null},
    {"name": "encoded-literal-star", "input": "vector_stores:vs_x@tags:%2A:read", "entitlement": null, "requirement": null},
    {"name": "four-segments-no-at", "input": "a:b:c:d", "entitlement": "too_many_segments", "requirement": "too_many_segments"},
    {"name": "partial-at", "input": "tenants:t1@vector_stores:vs_x:a:read", "entitlement": "too_many_segments", "requirement": "too_many_segments"},
    {"name": "empty-outer-resource", "input": ":vs_x@tags:a:read", "entitlement": "invalid_context", "requirement": "invalid_context"},
    {"name": "at-in-outer-resource", "input": "a@b:vs_x@tags:a:read", "entitlement": "invalid_context", "requirement": "invalid_context"},
    {"name": "empty-context-name", "input": "vector_stores:@tags:a:read", "entitlement": "invalid_context", "requirement": "invalid_context"},
    {"name": "empty-intermediate-resource", "input": "tenants:t1@:vs_x@tags:a:read", "entitlement": "invalid_context", "requirement": "invalid_context"},
    {"name": "empty-base-resource", "input": "vector_stores:vs_x@:a:read", "entitlement": "empty_resource", "requirement": "empty_resource"},
    {"name": "empty-verb", "input": "vector_stores:vs_x@tags:a:", "entitlement": "empty_verb", "requirement": "empty_verb"},
    {"name": "context-placeholder", "input": "vector_stores:{vs}@tags:a:read", "entitlement": "placeholder", "requirement": null},
    {"name": "name-placeholder-with-context", "input": "vector_stores:vs_x@tags:{t}:read", "entitlement": "placeholder", "requirement": null},
    {"name": "lowercase-hex", "input": "vector_stores:vs_x@tags:vis%3amembers:read", "entitlement": "non_canonical_encoding", "requirement": "non_canonical_encoding"},
    {"name": "over-encoded-slash", "input": "vector_stores:vs_x@tags:a%2Fb:read", "entitlement": "non_canonical_encoding", "requirement": "non_canonical_encoding"},
    {"name": "over-encoded-context-name", "input": "vector_stores:vs%5Fx@tags:a:read", "entitlement": "non_canonical_encoding", "requirement": "non_canonical_encoding"},
    {"name": "flat-lowercase-hex-unchanged", "input": "tags:vis%3amembers:read", "entitlement": null, "requirement": null},
    {"name": "flat-short-form-with-at-unchanged", "input": "tags:read@vector_stores:vs_x", "entitlement": null, "requirement": null}
  ],
  "encode": [
    {"input": "vis:members", "expect": "vis%3Amembers"},
    {"input": "vis:role:42", "expect": "vis%3Arole%3A42"},
    {"input": "vis/x", "expect": "vis/x"},
    {"input": "alice@example.com", "expect": "alice@example.com"},
    {"input": "*", "expect": "%2A"},
    {"input": "a*b", "expect": "a*b"},
    {"input": "100%", "expect": "100%25"},
    {"input": "{id}", "expect": "%7Bid%7D"},
    {"input": "a b", "expect": "a%20b"},
    {"input": "café", "expect": "caf%C3%A9"},
    {"input": "", "expect": ""},
    {"input": "/api/v1/files", "expect": "/api/v1/files"},
    {"input": "\t", "expect": "%09"},
    {"input": "\u007f", "expect": "%7F"}
  ],
  "canonical": [
    {"input": "vis%3Amembers", "expect": true},
    {"input": "vis%3amembers", "expect": false},
    {"input": "vis:members", "expect": false},
    {"input": "a%2Fb", "expect": false},
    {"input": "%2A", "expect": true},
    {"input": "a%2A", "expect": false},
    {"input": "*", "expect": false},
    {"input": "100%", "expect": false},
    {"input": "%G1", "expect": false},
    {"input": "caf%C3%A9", "expect": true},
    {"input": "/api/v1/files", "expect": true},
    {"input": "", "expect": true},
    {"input": "%FF", "expect": true}
  ]
}
```

- [ ] **Step 3: Check that the file parses**

Run: `python3 -c 'import json;d=json.load(open("conformance/contextual.json"));print({k:len(v) for k,v in d.items() if isinstance(v,list)})'`
Expected: `{'match': 26, 'dominates': 11, 'compact': 3, 'bind': 10, 'wildcard_requirements': 1, 'validate': 21, 'encode': 14, 'canonical': 13}`

- [ ] **Step 4: Commit**

```bash
git add SPEC.md conformance/contextual.json docs/superpowers/specs/2026-11-01-contextual-entitlements-design.md docs/superpowers/plans/2026-11-01-contextual-entitlements.md
git commit -m "docs(spec): contextual entitlements and canonical encoding (#8)"
```

---

### Task 2: Go: encoder, contextual parsing, matching and dominance

**Files:**
- Create: `go/encoding.go` (encoder and canonical check)
- Create: `go/context.go` (`patternContext`, contextual split, `contextCovers`, `render`)
- Modify: `go/entitlements.go`: `entitlementPattern` (add `contexts`), `parsePattern` (wrap a new pure `parse`), `matches`, `Dominates`, and the doc comment's *Encoding* paragraph (lines 37–45)
- Create: `go/conformance_test.go` (package `entitlements`, internal, so Task 3 can read bound `raw`)

**Interfaces:**
- Produces (exported): `func EncodeResourceName(name string) string`, `func IsCanonicalResourceName(s string) bool`
- Produces (internal, used by Task 3): `type patternContext struct{ resource, name, placeholder string }`; field `entitlementPattern.contexts []patternContext`; `func parse(s string) entitlementPattern` (pure, uncached); `func contextCovers(held, req []patternContext) bool`; `func (p entitlementPattern) render() string` (rebuilds the canonical string from parts, contexts included)
- Produces (test helper, used by Task 3): `func loadConformance(t *testing.T) conformance` in `conformance_test.go`, which decodes the full schema from Task 1

- [ ] **Step 1: Write the failing conformance runners**

In `go/conformance_test.go`, add `loadConformance` (`os.ReadFile("../conformance/contextual.json")`) and five table tests, one subtest per row named by the row's `name` (or input):
- `TestConformance_Match`: `NewEntitlementsChecker(nil, "bearer", false).WithStrictRequirements(row.Strict)`, then `VerifyEntitlements` equals `row.Expect`.
- `TestConformance_Dominates`: `_, ok := VerifyAttenuation([]string{row.Held}, []string{row.Requested})`, then `ok == row.Expect`.
- `TestConformance_Compact`: `Compact(row.Input)` equals `row.Expect`.
- `TestConformance_Encode`: `EncodeResourceName(row.Input) == row.Expect`.
- `TestConformance_Canonical`: `IsCanonicalResourceName(row.Input) == row.Expect`.

- [ ] **Step 2: Run them to check they fail**

Run: `cd go && go test ./... -run TestConformance -v`
Expected: a compile error (`EncodeResourceName` undefined).

- [ ] **Step 3: Implement `EncodeResourceName` and `IsCanonicalResourceName` in `go/encoding.go`**

- A `mustEncode(b byte) bool` over the exact byte set in Global Constraints.
- Encode iterates the bytes of the string; `"*"` returns `"%2A"`.
- The canonical check decodes strictly into a `[]byte`, returning false on a `%` that isn't followed by two hex digits (either case decodes). Then it compares `EncodeResourceName(string(decoded)) == s`.

- [ ] **Step 4: Implement contextual parsing and matching**

- `parse(s)` is the current `parsePattern` body moved out of the cache wrapper. Its 4+ segment branch checks whether every middle segment contains `@`. If so, it builds `contexts` (split each middle segment at `strings.LastIndex(seg, "@")`; `placeholder` comes from `placeholderKey(name)`); the base resource is the tail of the last middle segment, with resourceName `parts[n-2]`, verb `parts[n-1]`, `isPattern: true` and `placeholder: placeholderKey(parts[n-2])`. Otherwise the string is opaque, as today.
- `parsePattern` keeps its cache and calls `parse`.
- `matches`: keep the exact-raw and opaque checks. Then compute the base match (resource, verb, resourceName with the existing two-sided wildcard rule), and return `baseOK && contextCovers(ep.contexts, req.contexts)`.
- `Dominates`: replace the string splitting with `h, r := parse(held), parse(requested)`. Keep `held == requested` first and opaque-only-exact. Apply the existing resource, verb and held-side resourceName rules on the parsed fields, then AND in `contextCovers(h.contexts, r.contexts)`.
- `contextCovers` and `pairCovers` exactly as the spec's pseudocode, using `isWildcardName` for the held name.
- Replace the *Encoding* doc paragraph with one pointing at `EncodeResourceName` and SPEC *Encoding*.

- [ ] **Step 5: Run the runners and the whole suite**

Run: `cd go && go test ./... -v 2>&1 | tail -5`
Expected: `ok  	github.com/kdex-tech/entitlements/go`, with every pre-existing test unchanged and passing.

- [ ] **Step 6: Lint and commit**

Run: `cd go && make lint` (expected: no issues), then:
```bash
git add go/encoding.go go/context.go go/entitlements.go go/conformance_test.go
git commit -m "feat(go): contextual entitlements matching, dominance and canonical encoder (#8)"
```

---

### Task 3: Go: binding, strict mode, inventory and validation

**Files:**
- Modify: `go/entitlements.go`: `ParseRequirements` (`hasPlaceholder` covers context placeholders), `BindRequirements`, `WildcardRequirements`, `hasParsedEntitlement` (strict backstop), `validate`, reason constants and `detail()`
- Modify: `go/conformance_test.go` (add the bind, inventory and validate runners)

**Interfaces:**
- Consumes: `parse`, `patternContext`, `render`, `contextCovers` and `loadConformance` from Task 2.
- Produces: `const InvalidEntitlementInvalidContext InvalidEntitlementReason = "invalid_context"` and `const InvalidEntitlementNonCanonicalEncoding InvalidEntitlementReason = "non_canonical_encoding"`, with `detail()` strings `"context must be <resource>:<name>@ with a non-empty resource and name; use * for any name"` and `"a name in a contextual entitlement must be canonically encoded; see EncodeResourceName"`.

- [ ] **Step 1: Write the failing runners**

- `TestConformance_Bind`: `ec.ParseRequirements(Requirements{{"bearer": {row.Requirement}}})`, then `ec.BindRequirements(...)`. On `error`, map it to the code with `errors.Is` (`ErrUnboundPlaceholder` → `unbound_placeholder`, `ErrInvalidBoundValue` → `invalid_bound_value`, `ErrWildcardRequirement` → `wildcard_requirement`). Otherwise assert `bound.patterns[0]["bearer"][0].raw == row.Expect`.
- `TestConformance_WildcardRequirements`: one set holding `row.Requirements` under `bearer`; the result equals `row.Expect`.
- `TestConformance_Validate`: `ValidateEntitlement` and `ValidateRequirement`, comparing `errors.As(*InvalidEntitlementError).Reason` (or nil) with the row's `entitlement` / `requirement`.

- [ ] **Step 2: Run them to check they fail**

Run: `cd go && go test ./... -run 'TestConformance_(Bind|Wildcard|Validate)' -v`
Expected: a compile error on the new reason constants.

- [ ] **Step 3: Implement**

- **Strict sweep in `BindRequirements` and the `hasParsedEntitlement` backstop:** a pattern is strict-illegal iff `isWildcardName(resourceName)` (for the sweep, skipping placeholders) or any context name is a wildcard. The backstop also counts any resourceName or context placeholder as illegal.
- **Binding loop:** a pattern needs binding iff its resourceName or any context has a placeholder. Bind each with the existing unbound and invalid-value checks. Copy `contexts` with the names substituted (`placeholder` cleared), set `raw: p.render()` on the result, and keep constructing directly (no re-parse).
- **`WildcardRequirements`:** report iff the resourceName or any context name is a wildcard. Placeholders are never wildcards.
- **`validate`:**
  - Keep checks 1–2.
  - Split; for n ≥ 4, run the contextual test from `parse` or return `too_many_segments`.
  - For contextual strings, run the spec's table order 4–8.
  - Canonical checks: the resourceName is checked unless `isWildcardName`; context names unless `== "*"`; when `allowPlaceholder`, skip names that are placeholders.
  - Flat strings follow the existing path untouched.

- [ ] **Step 4: Run the whole suite**

Run: `cd go && go test ./... 2>&1 | tail -3`
Expected: `ok`, and no pre-existing test modified.

- [ ] **Step 5: Lint and commit**

```bash
cd go && make lint && cd ..
git add go/entitlements.go go/conformance_test.go
git commit -m "feat(go): contextual binding, strict mode, inventory and validation (#8)"
```

---

### Task 4: Rust: contextual entitlements, encoder and parse-once

**Files:**
- Modify: `rust/src/lib.rs`
- Create: `rust/tests/conformance.rs`

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct PatternContext { pub resource: String, pub name: String }`, and `Pattern::Structured { resource, name, verb, contexts: Vec<PatternContext> }`.
  - `InvalidEntitlementReason::{InvalidContext, NonCanonicalEncoding}` (`as_str` returns `"invalid_context"` / `"non_canonical_encoding"`, with the Go `detail()` strings).
  - `pub fn encode_resource_name(name: &str) -> String` and `pub fn is_canonical_resource_name(s: &str) -> bool`.
  - `pub struct ParsedEntitlements` (opaque) with `EntitlementsChecker::parse_entitlements(&self, e: &Entitlements) -> ParsedEntitlements` and `EntitlementsChecker::verify_parsed_entitlements(&self, e: &ParsedEntitlements, r: &Requirements) -> bool`.
- Keeps the public `Pattern::placeholder()` meaning (resourceName only) and `is_wildcard_name()` (resourceName only).

- [ ] **Step 1: Write the failing runner `rust/tests/conformance.rs`**

- Use `serde_json::Value` over `include_str!("../../conformance/contextual.json")`, with one `#[test]` per section, iterating rows and asserting with the row name in the message.
- Match: `EntitlementsChecker::new(vec![], "bearer".into()).with_strict_requirements(strict).verify(...)`.
- Dominates: `Pattern::verify_attenuation(&[held], &[req]).is_none()`.
- Compact: `Pattern::compact`.
- Bind: `bind_requirements`, mapping `BindError::{UnboundPlaceholder, InvalidBoundValue, WildcardRequirement}` to codes; on success, compare `out[0]["bearer"][0]`.
- Inventory: `wildcard_requirements`.
- Validate: `Pattern::validate_entitlement` / `validate_requirement` → `err.reason.as_str()`.
- Encode and canonical through the two free functions.
- Add `parse_once_matches_verify`: for every match row, `verify_parsed_entitlements(&parse_entitlements(e), r) == verify(e, r)`.

- [ ] **Step 2: Run it to check it fails**

Run: `cd rust && cargo test --test conformance`
Expected: a compile error (`encode_resource_name` not found).

- [ ] **Step 3: Implement**

- Mirror the Go logic: `parse` with the contextual branch, a private `context_covers` ANDed into `satisfies` and `dominates`, private helpers for "any context name wildcard" and "any context placeholder", the strict sweep and the `verify_set` backstop, binding of every placeholder, and `wildcard_requirements`.
- Re-emit through a private `fn render(&self) -> String`. It must produce `ctxres:ctxname@...@resource:name:verb`, and the short-form `name == "*"` renders as `*`.
- `verify` delegates to `verify_parsed_entitlements(&self.parse_entitlements(...), ...)`.
- Add `contexts: vec![]` to the existing `Pattern::Structured` literals in the unit tests (mechanical; the only allowed edit to existing tests).

- [ ] **Step 4: Run everything**

Run: `cd rust && cargo test 2>&1 | rg 'test result'`
Expected: every `test result: ok.` with `0 failed`.

- [ ] **Step 5: Lint and commit**

```bash
cd rust && make lint && cd ..
git add rust/src/lib.rs rust/tests/conformance.rs
git commit -m "feat(rust): contextual entitlements, canonical encoder and parse-once API (#8)"
```

---

### Task 5: Python: contextual entitlements, encoder and parse-once

**Files:**
- Modify: `python/src/entitlements/__init__.py`
- Create: `python/tests/test_conformance.py`

**Interfaces:**
- Produces:
  - `@dataclasses.dataclass(frozen=True) class PatternContext: resource: str; name: str`, and `Pattern.contexts: Tuple[PatternContext, ...] = ()` (a trailing field with a default, so existing constructors still work).
  - `InvalidEntitlementReason.INVALID_CONTEXT = "invalid_context"` and `.NON_CANONICAL_ENCODING = "non_canonical_encoding"`.
  - `def encode_resource_name(name: str) -> str` and `def is_canonical_resource_name(s: str) -> bool`.
  - `class ParsedEntitlements` (opaque), with `EntitlementsChecker.parse_entitlements(self, e) -> ParsedEntitlements` and `EntitlementsChecker.verify_parsed_entitlements(self, parsed, requirements) -> bool`. All new names exported from the package.

- [ ] **Step 1: Write the failing runner `python/tests/test_conformance.py`**

- Load `Path(__file__).resolve().parents[2] / "conformance" / "contextual.json"`, with one `pytest.mark.parametrize` test per section (ids from `name`/`input`), using the same mappings as Task 4.
- Bind errors map `UnboundPlaceholderError` / `InvalidBoundValueError` / `WildcardRequirementError` to codes.
- Validate maps `InvalidEntitlementError.reason.value`.
- Include the parse-once equivalence test.

- [ ] **Step 2: Run it to check it fails**

Run: `cd python && make test`
Expected: an `ImportError` on `encode_resource_name`.

- [ ] **Step 3: Implement**

Mirror Task 4. `encode_resource_name` iterates `name.encode("utf-8")`. `is_canonical_resource_name` decodes strictly into `bytes` and compares `encode` over the decoded bytes. Encode from bytes with a private helper rather than decoding to `str`, so `%FF` round-trips.

- [ ] **Step 4: Run tests and lint**

Run: `cd python && make test && make lint`
Expected: every test passes and `All checks passed!`.

- [ ] **Step 5: Commit**

```bash
git add python/src/entitlements/__init__.py python/tests/test_conformance.py
git commit -m "feat(python): contextual entitlements, canonical encoder and parse-once API (#8)"
```

---

### Task 6: TypeScript: contextual entitlements and encoder

**Files:**
- Modify: `typescript/src/index.ts`
- Create: `typescript/src/conformance.test.ts`

**Interfaces:**
- Produces:
  - An internal `contexts: PatternContext[]` on `EntitlementPattern`, with `interface PatternContext { resource: string; name: string; placeholder: string }`.
  - `InvalidEntitlementReason` gains `"invalid_context" | "non_canonical_encoding"`.
  - `export function encodeResourceName(name: string): string` and `export function isCanonicalResourceName(s: string): boolean`.

- [ ] **Step 1: Write the failing runner `typescript/src/conformance.test.ts`**

- Load the file with `JSON.parse(readFileSync(new URL("../../conformance/contextual.json", import.meta.url), "utf8"))`, with one `describe` per section and `it.each` over rows.
- Bind: `checker.bindRequirements(checker.parseRequirements(...), binding)`, then compare `bound.patterns[0]!["bearer"]![0]!.raw`. Errors map by `instanceof`.
- Dominates: `verifyAttenuation([held], [req]) === null`.
- Validate: compare `InvalidEntitlementError.reason`.

- [ ] **Step 2: Run it to check it fails**

Run: `cd typescript && npx vitest run src/conformance.test.ts`
Expected: FAIL (`encodeResourceName` is not exported).

- [ ] **Step 3: Implement**

- Mirror Task 3's direct construction in `bindRequirements`, with a `render(p)` helper for `raw`.
- The encoder works over `new TextEncoder().encode(name)`.
- The canonical check decodes into a `number[]` of bytes and re-encodes from bytes through a private helper.

- [ ] **Step 4: Run tests, lint and build**

Run: `cd typescript && make test && make lint && make build`
Expected: every test passes, eslint is clean, and `tsc` exits 0.

- [ ] **Step 5: Commit**

```bash
git add typescript/src/index.ts typescript/src/conformance.test.ts
git commit -m "feat(typescript): contextual entitlements and canonical encoder (#8)"
```

---

### Task 7: README, version and full verification

**Files:**
- Modify: `README.md` (add a *Contextual entitlements* section with the four grammar examples from the spec and an *Encoding* note pointing at the encoder, and remove any `url.PathEscape` advice)
- Modify: `VERSION` (`0.6.0` → `0.7.0`)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Update `README.md` and `VERSION`**

`rg -n 'PathEscape|Encoding' README.md` finds the text to replace.

- [ ] **Step 2: Run every port from the root**

Run: `make test && make lint`
Expected: every port's tests pass and every linter is clean.

- [ ] **Step 3: Check that no pre-existing test changed beyond the Rust literals**

Run: `git diff 0608d37 --stat -- go/entitlements_test.go go/entitlements_internal_test.go go/validate_test.go python/tests/test_entitlements.py typescript/src/index.test.ts`
Expected: no output. (`rust/src/lib.rs` tests changed only by `contexts: vec![]`.)

- [ ] **Step 4: Commit**

```bash
git add README.md VERSION
git commit -m "chore: bump version to 0.7.0 for contextual entitlements (#8)"
```

## Notes for the implementer

- **Don't tag.** The release tag waits for the quad (four parallel reviewers) and the maintainer's go-ahead.
- **Why context wildcards are held-side only:** the existing requirement-side resourceName wildcard is deprecated precisely because it widens gates. New syntax doesn't inherit that mistake: `vector_stores:*@…` as a requirement matches only a held wildcard context.
- **Why the strict check precedes the exact-raw fast path:** a held literal `vector_stores:{vs}@tags:a:read` would otherwise satisfy the identical unbound requirement. Go and Rust already order it this way; keep it in every port.
- **Not in this plan:** the KDexRoleBinding `context` field (kdex-crds), mint-time emission (kdex-host-manager), and knowdb's requirement change.
