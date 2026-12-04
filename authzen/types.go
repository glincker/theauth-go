package authzen

import "context"

// Default endpoint paths (section 10.1, table 1) and the well known metadata
// path (section 9.2).
const (
	PathEvaluation  = "/access/v1/evaluation"
	PathEvaluations = "/access/v1/evaluations"
	PathMetadata    = "/.well-known/authzen-configuration"
)

// Subject is the user or machine principal asked about (section 5.1).
type Subject struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Resource is the target of the access request (section 5.2).
type Resource struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is the kind of access asked for (section 5.3).
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// EvaluationRequest is one access evaluation request (section 6.1). Context is
// the environment (section 5.4).
type EvaluationRequest struct {
	Subject  Subject        `json:"subject"`
	Action   Action         `json:"action"`
	Resource Resource       `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

// EvaluationResponse is a Decision (sections 5.5 and 6.2).
type EvaluationResponse struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

// EvaluationsSemantic selects how a batch is executed (section 7.1.2.1).
type EvaluationsSemantic string

// The three semantics. ExecuteAll is the default.
const (
	ExecuteAll          EvaluationsSemantic = "execute_all"
	DenyOnFirstDeny     EvaluationsSemantic = "deny_on_first_deny"
	PermitOnFirstPermit EvaluationsSemantic = "permit_on_first_permit"
)

// Evaluation is one entry of a batch. A nil field takes the top level default
// (section 7.1.1).
type Evaluation struct {
	Subject  *Subject       `json:"subject,omitempty"`
	Action   *Action        `json:"action,omitempty"`
	Resource *Resource      `json:"resource,omitempty"`
	Context  map[string]any `json:"context,omitempty"`
}

// EvaluationsOptions is the options object of a batch (section 7.1.2).
type EvaluationsOptions struct {
	EvaluationsSemantic EvaluationsSemantic `json:"evaluations_semantic,omitempty"`
}

// EvaluationsRequest is the Access Evaluations request (section 7.1), for Go
// clients of a decision point.
type EvaluationsRequest struct {
	Subject     *Subject            `json:"subject,omitempty"`
	Action      *Action             `json:"action,omitempty"`
	Resource    *Resource           `json:"resource,omitempty"`
	Context     map[string]any      `json:"context,omitempty"`
	Evaluations []Evaluation        `json:"evaluations,omitempty"`
	Options     *EvaluationsOptions `json:"options,omitempty"`
}

// EvaluationsResponse lists decisions in request order (section 7.2).
type EvaluationsResponse struct {
	Evaluations []EvaluationResponse `json:"evaluations"`
}

// Metadata is the Policy Decision Point metadata document (section 9.1). The
// search endpoint members are absent because those APIs are not served.
type Metadata struct {
	PolicyDecisionPoint       string `json:"policy_decision_point"`
	AccessEvaluationEndpoint  string `json:"access_evaluation_endpoint"`
	AccessEvaluationsEndpoint string `json:"access_evaluations_endpoint,omitempty"`
}

// Decider answers one access evaluation. An error always denies and is never
// shown to the caller. Entries of a batch share default maps, so a Decider
// must not modify the request.
type Decider interface {
	Decide(ctx context.Context, req EvaluationRequest) (EvaluationResponse, error)
}

// DeciderFunc adapts a function to Decider.
type DeciderFunc func(ctx context.Context, req EvaluationRequest) (EvaluationResponse, error)

// Decide calls f.
func (f DeciderFunc) Decide(ctx context.Context, req EvaluationRequest) (EvaluationResponse, error) {
	return f(ctx, req)
}
