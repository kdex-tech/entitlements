package entitlements

import (
	"fmt"
	"strings"
)

// patternContext is one link of a contextual pattern's chain: the object its
// resource lives in (SPEC.md, Contexts). Chains are ordered outermost first.
type patternContext struct {
	resource string
	name     string
	// placeholder is the binding key when name is "{key}", else "".
	placeholder string
}

// splitContexts recognizes the contextual form. parts is s split on ':' and
// has at least 4 entries. It returns the context chain and the pattern's own
// resource, or ok=false when some middle segment has no '@' (then the string
// stays opaque, exactly as before contexts existed).
func splitContexts(parts []string) (contexts []patternContext, resource string, ok bool) {
	middles := parts[1 : len(parts)-2]
	for _, seg := range middles {
		if !strings.Contains(seg, "@") {
			return nil, "", false
		}
	}

	contexts = make([]patternContext, len(middles))
	ctxResource := parts[0]
	for i, seg := range middles {
		// Split at the LAST '@': a resource never contains '@', so a context
		// name may (users:alice@x.com@docs:d1:read).
		at := strings.LastIndex(seg, "@")
		name := seg[:at]
		contexts[i] = patternContext{
			resource:    ctxResource,
			name:        name,
			placeholder: placeholderKey(name),
		}
		ctxResource = seg[at+1:]
	}
	return contexts, ctxResource, true
}

// contextCovers reports whether a held context chain covers a required one:
// held must be an ordered subsequence of req, pair by pair (SPEC.md, Context
// coverage). A context-less held grant covers every context; a contextual one
// never covers a context-less requirement. Taking the earliest match for each
// held link is enough to decide whether held embeds in req.
func contextCovers(held, req []patternContext) bool {
	j := 0
	for _, h := range held {
		for j < len(req) && !pairCovers(h, req[j]) {
			j++
		}
		if j == len(req) {
			return false
		}
		j++
	}
	return true
}

// pairCovers honors a wildcard context name on the held side only: a
// requirement's "*" context is never widened to a specific held context.
func pairCovers(h, r patternContext) bool {
	return h.resource == r.resource && (isWildcardName(h.name) || h.name == r.name)
}

// hasWildcardName reports whether a structured pattern's resourceName or any
// of its context names is a wildcard: the requirement spellings strict mode
// rejects. A {placeholder} is never a wildcard.
func (ep entitlementPattern) hasWildcardName() bool {
	return ep.isPattern && (isWildcardName(ep.resourceName) || ep.hasWildcardContext())
}

// bindValue resolves one placeholder for BindRequirements, with the same
// errors for every placeholder position (resourceName or context name).
func bindValue(b Binding, key, raw string) (string, error) {
	v, ok := b[key]
	if !ok {
		return "", fmt.Errorf("%w: %q in requirement %q", ErrUnboundPlaceholder, key, raw)
	}
	if isWildcardName(v) || strings.Contains(v, ":") || placeholderKey(v) != "" {
		return "", fmt.Errorf("%w: %q bound to %q in requirement %q", ErrInvalidBoundValue, key, v, raw)
	}
	return v, nil
}

// hasWildcardContext reports whether any context name is a wildcard.
func (ep entitlementPattern) hasWildcardContext() bool {
	for _, c := range ep.contexts {
		if isWildcardName(c.name) {
			return true
		}
	}
	return false
}

// render rebuilds a structured pattern's string from its parts, contexts
// included. Used where a pattern is constructed rather than parsed.
func (ep entitlementPattern) render() string {
	var sb strings.Builder
	for _, c := range ep.contexts {
		sb.WriteString(c.resource)
		sb.WriteByte(':')
		sb.WriteString(c.name)
		sb.WriteByte('@')
	}
	sb.WriteString(ep.resource)
	sb.WriteByte(':')
	sb.WriteString(ep.resourceName)
	sb.WriteByte(':')
	sb.WriteString(ep.verb)
	return sb.String()
}

// hasPlaceholder reports whether the resourceName or any context name is a
// {placeholder}.
func (ep entitlementPattern) hasPlaceholder() bool {
	if ep.placeholder != "" {
		return true
	}
	for _, c := range ep.contexts {
		if c.placeholder != "" {
			return true
		}
	}
	return false
}
