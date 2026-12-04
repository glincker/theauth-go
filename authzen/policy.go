package authzen

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/glincker/theauth-go/v2/policy"
)

// ResourceSeparator joins resource type and id into a policy resource name.
const ResourceSeparator = ":"

// PolicySet is what applies to one evaluation. Boundary policies, when any,
// must also allow, so they only narrow.
type PolicySet struct {
	Identity []*policy.Policy
	Boundary []*policy.Policy
}

// PolicySource loads the policies for an evaluation.
type PolicySource interface {
	Policies(ctx context.Context, req EvaluationRequest) (PolicySet, error)
}

// PolicySourceFunc adapts a function to PolicySource.
type PolicySourceFunc func(ctx context.Context, req EvaluationRequest) (PolicySet, error)

// Policies calls f.
func (f PolicySourceFunc) Policies(ctx context.Context, req EvaluationRequest) (PolicySet, error) {
	return f(ctx, req)
}

// StaticPolicies applies the same documents to every subject. Use {principal.id}
// and condition keys inside them to tell subjects apart.
func StaticPolicies(docs ...*policy.Policy) PolicySource {
	return PolicySourceFunc(func(context.Context, EvaluationRequest) (PolicySet, error) {
		return PolicySet{Identity: docs}, nil
	})
}

// StoredPolicies loads attachments from store. A subject of type user, group or
// role gets the policies attached to that kind and id; other types get none, so
// they are denied. extra, when set, adds subjects such as a user's groups.
// Policies reached through a token subject form the boundary. Within one batch,
// attachments are loaded once per distinct subject list; extra runs per entry.
func StoredPolicies(store policy.Storage, extra func(ctx context.Context, req EvaluationRequest) ([]policy.Subject, error)) PolicySource {
	source := new(byte)
	return PolicySourceFunc(func(ctx context.Context, req EvaluationRequest) (PolicySet, error) {
		var subs []policy.Subject
		switch kind := policy.SubjectKind(req.Subject.Type); kind {
		case policy.SubjectUser, policy.SubjectGroup, policy.SubjectRole:
			subs = append(subs, policy.Subject{Kind: kind, ID: req.Subject.ID})
		}
		if extra != nil {
			more, err := extra(ctx, req)
			if err != nil {
				return PolicySet{}, fmt.Errorf("authzen: resolve subjects: %w", err)
			}
			subs = append(subs, more...)
		}
		if len(subs) == 0 {
			return PolicySet{}, nil
		}
		return memoFrom(ctx).policySet(ctx, source, subs, func() (PolicySet, error) {
			return loadPolicies(ctx, store, subs)
		})
	})
}

func loadPolicies(ctx context.Context, store policy.Storage, subs []policy.Subject) (PolicySet, error) {
	var set PolicySet
	attached, err := store.PoliciesFor(ctx, subs)
	if err != nil {
		return PolicySet{}, fmt.Errorf("authzen: load policies: %w", err)
	}
	for _, a := range attached {
		doc, err := policy.Parse(a.Record.Document)
		if err != nil {
			return PolicySet{}, fmt.Errorf("authzen: stored policy %q: %w", a.Record.ID, err)
		}
		doc.ID = a.Record.ID
		if a.Subject.Kind == policy.SubjectToken {
			set.Boundary = append(set.Boundary, doc)
		} else {
			set.Identity = append(set.Identity, doc)
		}
	}
	return set, nil
}

// PolicyDecider decides with the policy package. An escalation is a deny whose
// context names the requirement.
type PolicyDecider struct {
	Evaluator policy.Evaluator
	// Source is required.
	Source PolicySource
	// Request overrides the mapping; nil means PolicyRequest.
	Request func(EvaluationRequest) (policy.Request, error)
}

// Decide maps req, loads its policies and evaluates them. The response context
// holds decision_code, and escalation.requirement for an escalation. Policy ids
// and reasons are not disclosed.
func (d *PolicyDecider) Decide(ctx context.Context, req EvaluationRequest) (EvaluationResponse, error) {
	if d.Source == nil {
		return EvaluationResponse{}, errors.New("authzen: PolicyDecider.Source is nil")
	}
	toRequest := d.Request
	if toRequest == nil {
		toRequest = func(r EvaluationRequest) (policy.Request, error) { return policyRequest(r, memoFrom(ctx)) }
	}
	preq, err := toRequest(req)
	if err != nil {
		return EvaluationResponse{}, err
	}
	set, err := d.Source.Policies(ctx, req)
	if err != nil {
		return EvaluationResponse{}, err
	}
	dec := d.Evaluator.EvaluateWithBoundary(preq, set.Identity, set.Boundary)
	out := EvaluationResponse{Decision: dec.Allowed, Context: map[string]any{"decision_code": string(dec.Code)}}
	if dec.Effect == policy.Escalate && dec.Escalation != nil {
		out.Context["escalation"] = map[string]any{"requirement": string(dec.Escalation.Requirement)}
	}
	return out, nil
}

// PolicyRequest is the default mapping onto the policy engine:
//
//	Action                action.name
//	Resource              resource.type + ":" + resource.id
//	IP                    context.ip (must be an IP address when present)
//	Amount                action.properties.amount (number)
//	Currency              action.properties.currency (string)
//	Irreversible          action.properties.irreversible (boolean)
//	DataClass             resource.properties.data_class (string)
//
// Attributes hold principal.id, principal.kind, subject.type, subject.id,
// action.name, resource.type, resource.id, and every string, number or boolean
// member of subject.properties, action.properties, resource.properties and
// context under that prefix. Objects, arrays and nulls are left out. The clock
// is the server's; context.time is an attribute only. A resource type holding
// ":" or a mapped member of the wrong type is an error, which denies.
func PolicyRequest(req EvaluationRequest) (policy.Request, error) { return policyRequest(req, nil) }

func policyRequest(req EvaluationRequest, memo *batchMemo) (policy.Request, error) {
	if strings.Contains(req.Resource.Type, ResourceSeparator) {
		return policy.Request{}, fmt.Errorf("authzen: resource type must not contain %q", ResourceSeparator)
	}
	attrs := map[string]string{}
	for prefix, m := range map[string]map[string]any{
		"subject.properties.": req.Subject.Properties, "action.properties.": req.Action.Properties,
		"resource.properties.": req.Resource.Properties, "context.": req.Context,
	} {
		memo.scalars(attrs, prefix, m)
	}
	attrs["principal.id"], attrs["principal.kind"] = req.Subject.ID, req.Subject.Type
	attrs["subject.id"], attrs["subject.type"] = req.Subject.ID, req.Subject.Type
	attrs["resource.id"], attrs["resource.type"] = req.Resource.ID, req.Resource.Type
	attrs["action.name"] = req.Action.Name
	out := policy.Request{Action: req.Action.Name, Resource: req.Resource.Type + ResourceSeparator + req.Resource.ID, Attributes: attrs}
	var ip string
	err := errors.Join(
		typed(req.Context, "ip", "context.ip", &ip),
		typed(req.Action.Properties, "amount", "action.properties.amount", &out.Amount),
		typed(req.Action.Properties, "currency", "action.properties.currency", &out.Currency),
		typed(req.Action.Properties, "irreversible", "action.properties.irreversible", &out.Irreversible),
		typed(req.Resource.Properties, "data_class", "resource.properties.data_class", &out.DataClass),
	)
	if err != nil {
		return policy.Request{}, err
	}
	if ip != "" {
		if _, err := netip.ParseAddr(ip); err != nil {
			return policy.Request{}, errors.New("authzen: context.ip is not an IP address")
		}
		out.IP = ip
	}
	return out, nil
}

// typed copies a member the engine acts on. Skipping a wrong type would silently
// disable the condition or risk tier that reads it.
func typed[T any](m map[string]any, key, name string, into *T) error {
	v, ok := member(m, key)
	if !ok {
		return nil
	}
	t, ok := v.(T)
	if !ok {
		return fmt.Errorf("authzen: %s has the wrong type", name)
	}
	*into = t
	return nil
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	}
	return "", false
}
