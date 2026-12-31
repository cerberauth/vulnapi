package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/operation"
)

// TargetKind is a set of the kinds of scans a check takes part in.
type TargetKind uint

const (
	// KindREST is a scan of HTTP operations, from a URL or an OpenAPI document.
	KindREST TargetKind = 1 << iota
	// KindGraphQL is a scan of a GraphQL endpoint.
	KindGraphQL
	// KindDiscovery is the discovery of what a host exposes.
	KindDiscovery
	// KindDomain is the discovery of the APIs of the subdomains of a domain.
	KindDomain

	// KindAPI is any scan of an API.
	KindAPI = KindREST | KindGraphQL
)

// AuthRequirement is the authentication an operation must have for a check to
// run on it.
type AuthRequirement string

const (
	// AuthNone checks run on any operation.
	AuthNone AuthRequirement = ""
	// AuthAny checks need an operation with a security scheme.
	AuthAny AuthRequirement = "any"
	// AuthJWT checks need an operation which only accepts JWT bearer tokens.
	AuthJWT AuthRequirement = "jwt"
)

// Skip returns the decision skipping the operations not meeting r.
func (r AuthRequirement) Skip() harnessx.SkipDecision {
	return harnessx.SkipResourceWhen(func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) string {
		if r == AuthNone {
			return ""
		}
		op, ok := harnessx.ResourceDataAs[*operation.Operation](resource)
		if !ok {
			return "resource is missing operation data"
		}
		scheme := op.PrimarySecurityScheme()
		if r == AuthAny {
			if scheme == nil || scheme.GetType() == auth.None {
				return "operation has no authentication"
			}
			return ""
		}
		if !scheme.IsJWT() {
			return "security scheme is not a JWT bearer token"
		}
		if op.AcceptsUnauthenticated() {
			return "operation allows anonymous access"
		}
		return ""
	})
}

// Registration is a check and what scans need to know to select it.
type Registration struct {
	// Check reports findings, or only fetches data for others when Internal.
	Check harnessx.Check
	// Targets are the kinds of scans running the check. The checks it depends
	// on come along whatever theirs are.
	Targets TargetKind
	// Auth skips the operations without the authentication the check needs. It
	// only applies to the checks running once per operation.
	Auth AuthRequirement
	// Aliases are the former IDs of the check, which --scans, --exclude-scans
	// and suppressions still accept.
	Aliases []string
	// Preparation marks an internal check sending no request, which a dry run
	// can then execute.
	Preparation bool
}

func (r Registration) validate() error {
	id := r.Check.ID
	switch {
	case id == "":
		return errors.New("a check must have an ID")
	case r.Check.Scope == harnessx.ScopePerResource && r.Check.RunResource == nil && r.Check.RunResourceVariant == nil,
		r.Check.Scope == harnessx.ScopeGlobal && r.Check.Run == nil && r.Check.RunVariant == nil:
		return fmt.Errorf("check %s has no run function for its scope", id)
	case r.Targets == 0:
		return fmt.Errorf("check %s has no target kind", id)
	case len(r.Check.Findings) == 0 && !r.Check.Internal:
		return fmt.Errorf("check %s declares no finding and is not internal", id)
	case r.Auth != AuthNone && r.Auth != AuthAny && r.Auth != AuthJWT:
		return fmt.Errorf("check %s has an unknown auth requirement %q", id, r.Auth)
	case r.Auth != AuthNone && r.Check.Scope != harnessx.ScopePerResource:
		return fmt.Errorf("check %s requires authentication but does not run per operation", id)
	case r.Preparation && !r.Check.Internal:
		return fmt.Errorf("check %s prepares data but is not internal", id)
	}
	return nil
}

// check returns the check of r, skipped on the operations not meeting Auth.
func (r Registration) check() harnessx.Check {
	check := r.Check
	if r.Auth == AuthNone {
		return check
	}
	own, required := check.Skip, r.Auth.Skip()
	check.Skip = harnessx.SkipResourceWhen(func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) string {
		// the reason of the check itself is the most precise one
		if reason := own.EvalResource(ctx, target, resource, store); reason != "" {
			return reason
		}
		return required.EvalResource(ctx, target, resource, store)
	})
	return check
}

// Registry holds the checks scans choose from. Fill it before the first scan:
// scans can then share it, as they only read it.
type Registry struct {
	registrations []Registration
	index         map[harnessx.CheckID]int
}

// NewRegistry returns a registry with registrations, and panics when Register
// refuses them. See scan/checks for one with the checks of vulnapi.
func NewRegistry(registrations ...Registration) *Registry {
	r := &Registry{index: map[harnessx.CheckID]int{}}
	if err := r.Register(registrations...); err != nil {
		panic(err)
	}
	return r
}

// Register adds registrations, or none of them when one is invalid or uses an
// ID which is already taken.
func (r *Registry) Register(registrations ...Registration) error {
	added := map[harnessx.CheckID]bool{}
	for _, registration := range registrations {
		if err := registration.validate(); err != nil {
			return err
		}
		id := registration.Check.ID
		if _, taken := r.index[id]; taken || added[id] {
			return fmt.Errorf("check %s is already registered", id)
		}
		added[id] = true
	}
	for _, registration := range registrations {
		r.index[registration.Check.ID] = len(r.registrations)
		r.registrations = append(r.registrations, registration)
	}
	return nil
}

// All returns the registrations, in the order they were added.
func (r *Registry) All() []Registration {
	if r == nil {
		return nil
	}
	return slices.Clone(r.registrations)
}

// Select returns the checks taking part in the scans of kind, and the
// registered checks they depend on.
func (r *Registry) Select(kind TargetKind) []Registration {
	if r == nil {
		return nil
	}
	selected := make([]bool, len(r.registrations))
	var visit func(i int)
	visit = func(i int) {
		if selected[i] {
			return
		}
		selected[i] = true
		for _, dependency := range r.registrations[i].Check.DependsOn {
			if j, ok := r.index[dependency]; ok {
				visit(j)
			}
		}
	}
	for i, registration := range r.registrations {
		if registration.Targets&kind != 0 {
			visit(i)
		}
	}

	var out []Registration
	for i, registration := range r.registrations {
		if selected[i] {
			out = append(out, registration)
		}
	}
	return out
}

// Aliases returns the former IDs of the check id.
func (r *Registry) Aliases(id string) []string {
	if r == nil {
		return nil
	}
	i, ok := r.index[harnessx.CheckID(id)]
	if !ok {
		return nil
	}
	return slices.Clone(r.registrations[i].Aliases)
}

// Matches reports whether a --scans pattern selects the check id, by its ID or
// one of its former ones.
func (r *Registry) Matches(pattern string, id string) bool {
	return matchesAny([]string{pattern}, append([]string{id}, r.Aliases(id)...))
}
