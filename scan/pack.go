package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/embed"
	"github.com/cerberauth/vulnapi/operation"
)

// Pack embeds the harnessx checks of another library, which know nothing about
// operations, as checks running on each operation.
type Pack struct {
	// Checks are the checks of the library.
	Checks []harnessx.Check
	// Expose lists the ones to register. Those they depend on come along as
	// internal checks.
	Expose []PackCheck

	// Context builds what the checks of the library read as their target data
	// from op. When nil, they receive the TargetOptions of the scan.
	Context func(ctx context.Context, target harnessx.Target, op *operation.Operation) (any, error)
	// ContextID is the ID of the internal check running Context, by default
	// "<namespace>.context" after the ID of the first check.
	ContextID harnessx.CheckID

	// Targets and Auth apply to every check of the pack.
	Targets TargetKind
	Auth    AuthRequirement
}

// PackCheck declares a check of a library under its vulnapi identity.
type PackCheck struct {
	// Source is the ID of the check in the library.
	Source harnessx.CheckID
	// ID is its vulnapi ID, Source when empty. Setting it keeps the vulnapi ID
	// stable when the library renames the check.
	ID harnessx.CheckID
	// Link replaces the documentation page of the findings of the check.
	Link string
	// Aliases are the former vulnapi IDs of the check.
	Aliases []string
	// Confidence replaces the default confidence of the check.
	Confidence harnessx.Confidence
}

// Registrations returns the registrations of the exposed checks and of what
// they depend on.
func (p Pack) Registrations() ([]Registration, error) {
	if len(p.Expose) == 0 {
		return nil, errors.New("a pack must expose at least one check")
	}

	sources := make([]harnessx.CheckID, 0, len(p.Expose))
	renamed := map[harnessx.CheckID]harnessx.CheckID{}
	exposed := map[harnessx.CheckID]PackCheck{}
	for _, check := range p.Expose {
		id := cmp.Or(check.ID, check.Source)
		if _, taken := exposed[id]; taken || slices.Contains(sources, check.Source) {
			return nil, fmt.Errorf("check %s is exposed twice", id)
		}
		sources = append(sources, check.Source)
		renamed[check.Source] = id
		exposed[id] = check
	}

	selected, err := embed.Select(p.Checks, sources...)
	if err != nil {
		return nil, err
	}
	options := embed.Options{
		Scope:     harnessx.ScopePerResource,
		ContextID: p.ContextID,
		Skip:      p.Auth.Skip(),
		Rename:    func(id harnessx.CheckID) harnessx.CheckID { return cmp.Or(renamed[id], id) },
	}
	if p.Context != nil {
		options.Context = func(ctx context.Context, target harnessx.Target, resource *harnessx.Resource) (any, error) {
			if resource == nil {
				return nil, errors.New("no resource to build the pack context from")
			}
			op, ok := harnessx.ResourceDataAs[*operation.Operation](*resource)
			if !ok {
				return nil, errors.New("resource missing *operation.Operation")
			}
			return p.Context(ctx, target, op)
		}
	}
	checks, err := embed.Checks(selected, options)
	if err != nil {
		return nil, err
	}

	registrations := make([]Registration, 0, len(checks))
	for i, check := range checks {
		registration := Registration{
			Targets: p.Targets,
			Auth:    p.Auth,
			// embed puts the context check first
			Preparation: p.Context != nil && i == 0,
		}
		if declared, ok := exposed[check.ID]; ok {
			registration.Aliases = declared.Aliases
			check.Confidence = cmp.Or(declared.Confidence, check.Confidence)
			if declared.Link != "" {
				check.Findings = slices.Clone(check.Findings)
				for j := range check.Findings {
					check.Findings[j].Link = declared.Link
				}
			}
		} else {
			check.Internal = true
		}
		registration.Check = check
		registrations = append(registrations, registration)
	}
	return registrations, nil
}

// MustRegistrations is like Registrations but panics on error.
func (p Pack) MustRegistrations() []Registration {
	registrations, err := p.Registrations()
	if err != nil {
		panic(err)
	}
	return registrations
}
