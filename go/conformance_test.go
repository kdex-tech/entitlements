package entitlements

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// conformance mirrors conformance/contextual.json, the normative cross-port
// vector file (SPEC.md, Conformance). Every port runs every row.
type conformance struct {
	Match []struct {
		Name        string   `json:"name"`
		Held        []string `json:"held"`
		Requirement string   `json:"requirement"`
		Strict      bool     `json:"strict"`
		Expect      bool     `json:"expect"`
	} `json:"match"`
	Dominates []struct {
		Name      string `json:"name"`
		Held      string `json:"held"`
		Requested string `json:"requested"`
		Expect    bool   `json:"expect"`
	} `json:"dominates"`
	Compact []struct {
		Name   string   `json:"name"`
		Input  []string `json:"input"`
		Expect []string `json:"expect"`
	} `json:"compact"`
	Bind []struct {
		Name        string            `json:"name"`
		Requirement string            `json:"requirement"`
		Binding     map[string]string `json:"binding"`
		Strict      bool              `json:"strict"`
		Expect      string            `json:"expect"`
		Error       string            `json:"error"`
	} `json:"bind"`
	WildcardRequirements []struct {
		Name         string   `json:"name"`
		Requirements []string `json:"requirements"`
		Expect       []string `json:"expect"`
	} `json:"wildcard_requirements"`
	Validate []struct {
		Name        string  `json:"name"`
		Input       string  `json:"input"`
		Entitlement *string `json:"entitlement"`
		Requirement *string `json:"requirement"`
	} `json:"validate"`
	Encode []struct {
		Input  string `json:"input"`
		Expect string `json:"expect"`
		Error  bool   `json:"error"`
	} `json:"encode"`
	Canonical []struct {
		Input  string `json:"input"`
		Expect bool   `json:"expect"`
	} `json:"canonical"`
	VerifyResource []struct {
		Name         string   `json:"name"`
		Resource     string   `json:"resource"`
		ResourceName string   `json:"resource_name"`
		Verb         string   `json:"verb"`
		Held         []string `json:"held"`
		Strict       bool     `json:"strict"`
		Expect       bool     `json:"expect"`
	} `json:"verify_resource"`
}

func loadConformance(t *testing.T) conformance {
	t.Helper()
	raw, err := os.ReadFile("../conformance/contextual.json")
	require.NoError(t, err)
	var c conformance
	require.NoError(t, json.Unmarshal(raw, &c))
	return c
}

func TestConformance_Match(t *testing.T) {
	for _, row := range loadConformance(t).Match {
		t.Run(row.Name, func(t *testing.T) {
			ec := NewEntitlementsChecker(nil, "bearer", false).WithStrictRequirements(row.Strict)
			got := ec.VerifyEntitlements(
				Entitlements{"bearer": row.Held},
				Requirements{{"bearer": {row.Requirement}}},
			)
			assert.Equal(t, row.Expect, got)
		})
	}
}

func TestConformance_Dominates(t *testing.T) {
	for _, row := range loadConformance(t).Dominates {
		t.Run(row.Name, func(t *testing.T) {
			_, ok := VerifyAttenuation([]string{row.Held}, []string{row.Requested})
			assert.Equal(t, row.Expect, ok)
		})
	}
}

func TestConformance_Compact(t *testing.T) {
	for _, row := range loadConformance(t).Compact {
		t.Run(row.Name, func(t *testing.T) {
			assert.Equal(t, row.Expect, Compact(row.Input))
		})
	}
}

func TestConformance_Encode(t *testing.T) {
	for _, row := range loadConformance(t).Encode {
		t.Run(row.Input, func(t *testing.T) {
			got, err := EncodeResourceName(row.Input)
			if row.Error {
				assert.ErrorIs(t, err, ErrInvalidResourceName)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, row.Expect, got)
		})
	}
}

func TestConformance_Canonical(t *testing.T) {
	for _, row := range loadConformance(t).Canonical {
		t.Run(row.Input, func(t *testing.T) {
			assert.Equal(t, row.Expect, IsCanonicalResourceName(row.Input))
		})
	}
}

func TestConformance_Bind(t *testing.T) {
	for _, row := range loadConformance(t).Bind {
		t.Run(row.Name, func(t *testing.T) {
			ec := NewEntitlementsChecker(nil, "bearer", false).WithStrictRequirements(row.Strict)
			reqs := ec.ParseRequirements(Requirements{{"bearer": {row.Requirement}}})
			bound, err := ec.BindRequirements(reqs, Binding(row.Binding))
			if row.Error != "" {
				require.Error(t, err)
				code := ""
				switch {
				case errors.Is(err, ErrUnboundPlaceholder):
					code = "unbound_placeholder"
				case errors.Is(err, ErrInvalidBoundValue):
					code = "invalid_bound_value"
				case errors.Is(err, ErrWildcardRequirement):
					code = "wildcard_requirement"
				}
				assert.Equal(t, row.Error, code, err.Error())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, row.Expect, bound.patterns[0]["bearer"][0].raw)
		})
	}
}

func TestConformance_WildcardRequirements(t *testing.T) {
	for _, row := range loadConformance(t).WildcardRequirements {
		t.Run(row.Name, func(t *testing.T) {
			ec := NewEntitlementsChecker(nil, "bearer", false)
			got := ec.WildcardRequirements(Requirements{{"bearer": row.Requirements}})
			assert.Equal(t, row.Expect, got)
		})
	}
}

func TestConformance_Validate(t *testing.T) {
	reason := func(err error) *string {
		if err == nil {
			return nil
		}
		var ie *InvalidEntitlementError
		if !errors.As(err, &ie) {
			s := "not an InvalidEntitlementError: " + err.Error()
			return &s
		}
		s := string(ie.Reason)
		return &s
	}
	for _, row := range loadConformance(t).Validate {
		t.Run(row.Name, func(t *testing.T) {
			assert.Equal(t, row.Entitlement, reason(ValidateEntitlement(row.Input)), "entitlement")
			assert.Equal(t, row.Requirement, reason(ValidateRequirement(row.Input)), "requirement")
		})
	}
}

func TestConformance_VerifyResource(t *testing.T) {
	for _, row := range loadConformance(t).VerifyResource {
		t.Run(row.Name, func(t *testing.T) {
			ec := NewEntitlementsChecker(nil, "bearer", false).WithStrictRequirements(row.Strict)
			got, err := ec.VerifyResourceEntitlements(row.Resource, row.ResourceName,
				Entitlements{"bearer": row.Held}, nil, row.Verb)
			assert.Equal(t, row.Expect, got && err == nil)
		})
	}
}

// EncodeResourceName refuses a name with no UTF-8 encoding: two distinct
// ill-formed names must never share one canonical name (and so one grant).
func TestEncodeResourceName_RejectsInvalidUTF8(t *testing.T) {
	_, err := EncodeResourceName("a\xffb")
	assert.ErrorIs(t, err, ErrInvalidResourceName)
}
