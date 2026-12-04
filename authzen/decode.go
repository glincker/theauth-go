package authzen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// requestError is a client mistake. Its text is sent back, so it must name
// members only and never echo values.
type requestError string

func (e requestError) Error() string { return string(e) }

func badRequest(format string, args ...any) error { return requestError(fmt.Sprintf(format, args...)) }

// maxExactInt is the largest integer an IEEE 754 double holds exactly.
const maxExactInt = 1 << 53

// parseObject decodes a request body under the I-JSON rules of section 11.5.
// encoding/json alone would merge duplicate members, match names without case
// and replace bad Unicode, any of which lets two parties read different requests.
func parseObject(body []byte, maxDepth int) (map[string]any, error) {
	if !utf8.Valid(body) {
		return nil, badRequest("request body is not valid UTF-8")
	}
	if !json.Valid(body) {
		return nil, badRequest("request body is not valid JSON")
	}
	if hasUnpairedSurrogate(body) {
		return nil, badRequest("request body has an unpaired surrogate")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := readValue(dec, maxDepth)
	if err != nil {
		var re requestError
		if errors.As(err, &re) {
			return nil, re
		}
		return nil, badRequest("request body is not valid JSON")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, badRequest("request body must be a JSON object")
	}
	return obj, nil
}

func readValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("authzen: read JSON: %w", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth <= 0 {
			return nil, badRequest("request body is nested too deeply")
		}
		var out any
		if t == '{' {
			out, err = readMembers(dec, depth-1)
		} else {
			out, err = readElements(dec, depth-1)
		}
		if err != nil {
			return nil, err
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("authzen: read JSON: %w", err)
		}
		return out, nil
	case json.Number:
		return number(t.String())
	default:
		return t, nil
	}
}

func readMembers(dec *json.Decoder, depth int) (map[string]any, error) {
	m := map[string]any{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("authzen: read JSON: %w", err)
		}
		name, ok := key.(string)
		if !ok {
			return nil, badRequest("request body is not valid JSON")
		}
		if _, dup := m[name]; dup {
			return nil, badRequest("request body repeats a member name")
		}
		if m[name], err = readValue(dec, depth); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func readElements(dec *json.Decoder, depth int) ([]any, error) {
	list := []any{}
	for dec.More() {
		v, err := readValue(dec, depth)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, nil
}

func number(s string) (float64, error) {
	f, err := strconv.ParseFloat(s, 64)
	if err == nil && !strings.ContainsAny(s, ".eE") {
		var n int64
		if n, err = strconv.ParseInt(s, 10, 64); n > maxExactInt || n < -maxExactInt {
			return 0, badRequest("request body has a number beyond double precision")
		}
	}
	if err != nil {
		return 0, badRequest("request body has a number beyond double precision")
	}
	return f, nil
}

// hasUnpairedSurrogate scans valid JSON, where a backslash only occurs inside strings.
func hasUnpairedSurrogate(b []byte) bool {
	unit := func(i int) (uint64, bool) {
		if i+6 > len(b) || b[i] != '\\' || b[i+1] != 'u' {
			return 0, false
		}
		n, err := strconv.ParseUint(string(b[i+2:i+6]), 16, 16)
		return n, err == nil
	}
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		n, ok := unit(i)
		if !ok {
			i++
			continue
		}
		switch {
		case n >= 0xDC00 && n <= 0xDFFF:
			return true
		case n >= 0xD800 && n <= 0xDBFF:
			low, ok := unit(i + 6)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		default:
			i += 5
		}
	}
	return false
}

// member returns a member that is present and not null (section 11.5).
func member(obj map[string]any, name string) (any, bool) {
	v, ok := obj[name]
	return v, ok && v != nil
}

func optionalObject(obj map[string]any, name, path string) (map[string]any, error) {
	v, ok := member(obj, name)
	if !ok {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, badRequest("%s%s must be an object", path, name)
	}
	return m, nil
}

func requiredString(obj map[string]any, name, path string) (string, error) {
	v, ok := member(obj, name)
	if !ok {
		return "", badRequest("%s%s is required", path, name)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", badRequest("%s%s must be a non empty string", path, name)
	}
	return s, nil
}

// entity reads a subject or resource (sections 5.1 and 5.2).
func entity(v any, path string) (typ, id string, props map[string]any, err error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return "", "", nil, badRequest("%s must be an object", path)
	}
	if typ, err = requiredString(obj, "type", path+"."); err != nil {
		return "", "", nil, err
	}
	if id, err = requiredString(obj, "id", path+"."); err != nil {
		return "", "", nil, err
	}
	// Ids are compared byte for byte, so only one spelling of the same text is accepted.
	if !norm.NFC.IsNormalString(id) {
		return "", "", nil, badRequest("%s.id must be in Unicode Normalization Form C", path)
	}
	props, err = optionalObject(obj, "properties", path+".")
	return typ, id, props, err
}

func action(v any, path string) (Action, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return Action{}, badRequest("%s must be an object", path)
	}
	name, err := requiredString(obj, "name", path+".")
	if err != nil {
		return Action{}, err
	}
	props, err := optionalObject(obj, "properties", path+".")
	return Action{Name: name, Properties: props}, err
}

type limits struct{ evaluations, members int }

// capped refuses objects whose members would all be mapped again for every entry.
func capped(e Evaluation, path string, max int) error {
	check := func(name string, m map[string]any) error {
		if len(m) > max {
			return badRequest("%s%s has more than %d members", path, name, max)
		}
		return nil
	}
	if e.Subject != nil {
		if err := check("subject.properties", e.Subject.Properties); err != nil {
			return err
		}
	}
	if e.Action != nil {
		if err := check("action.properties", e.Action.Properties); err != nil {
			return err
		}
	}
	if e.Resource != nil {
		if err := check("resource.properties", e.Resource.Properties); err != nil {
			return err
		}
	}
	return check("context", e.Context)
}

// partial parses whichever of the four members are present, so a bad top level
// default is rejected even when every entry overrides it.
func partial(obj map[string]any, path string, maxMembers int) (Evaluation, error) {
	var e Evaluation
	if v, ok := member(obj, "subject"); ok {
		typ, id, props, err := entity(v, path+"subject")
		if err != nil {
			return e, err
		}
		e.Subject = &Subject{Type: typ, ID: id, Properties: props}
	}
	if v, ok := member(obj, "resource"); ok {
		typ, id, props, err := entity(v, path+"resource")
		if err != nil {
			return e, err
		}
		e.Resource = &Resource{Type: typ, ID: id, Properties: props}
	}
	if v, ok := member(obj, "action"); ok {
		a, err := action(v, path+"action")
		if err != nil {
			return e, err
		}
		e.Action = &a
	}
	var err error
	if e.Context, err = optionalObject(obj, "context", path); err != nil {
		return e, err
	}
	return e, capped(e, path, maxMembers)
}

// merge applies defaults: a member of the entry replaces the whole default
// (section 7.1.1), and the three required members must then exist.
func merge(def, e Evaluation, path string) (EvaluationRequest, error) {
	if e.Subject == nil {
		e.Subject = def.Subject
	}
	if e.Action == nil {
		e.Action = def.Action
	}
	if e.Resource == nil {
		e.Resource = def.Resource
	}
	if e.Context == nil {
		e.Context = def.Context
	}
	switch {
	case e.Subject == nil:
		return EvaluationRequest{}, badRequest("%ssubject is required", path)
	case e.Action == nil:
		return EvaluationRequest{}, badRequest("%saction is required", path)
	case e.Resource == nil:
		return EvaluationRequest{}, badRequest("%sresource is required", path)
	}
	return EvaluationRequest{Subject: *e.Subject, Action: *e.Action, Resource: *e.Resource, Context: e.Context}, nil
}

func semanticOf(obj map[string]any) (EvaluationsSemantic, error) {
	opts, err := optionalObject(obj, "options", "")
	if err != nil {
		return "", err
	}
	v, ok := member(opts, "evaluations_semantic")
	if !ok {
		return ExecuteAll, nil
	}
	s, _ := v.(string)
	switch sem := EvaluationsSemantic(s); sem {
	case ExecuteAll, DenyOnFirstDeny, PermitOnFirstPermit:
		return sem, nil
	}
	return "", badRequest("options.evaluations_semantic must be execute_all, deny_on_first_deny or permit_on_first_permit")
}

type parsed struct {
	requests []EvaluationRequest
	semantic EvaluationsSemantic
	// batch is false for a single evaluation, including a batch body without
	// a non empty evaluations array (section 7.1).
	batch bool
}

func parseRequest(obj map[string]any, batchEndpoint bool, lim limits) (parsed, error) {
	out := parsed{semantic: ExecuteAll}
	def, err := partial(obj, "", lim.members)
	if err != nil {
		return out, err
	}
	var list []any
	if batchEndpoint {
		if out.semantic, err = semanticOf(obj); err != nil {
			return out, err
		}
		if v, ok := member(obj, "evaluations"); ok {
			if list, ok = v.([]any); !ok {
				return out, badRequest("evaluations must be an array")
			}
		}
	}
	if len(list) == 0 {
		req, err := merge(def, Evaluation{}, "")
		out.requests = []EvaluationRequest{req}
		return out, err
	}
	if len(list) > lim.evaluations {
		return out, badRequest("evaluations has more than %d entries", lim.evaluations)
	}
	out.batch = true
	for i, v := range list {
		path := "evaluations[" + strconv.Itoa(i) + "]."
		item, ok := v.(map[string]any)
		if !ok {
			return out, badRequest("evaluations[%d] must be an object", i)
		}
		e, err := partial(item, path, lim.members)
		if err != nil {
			return out, err
		}
		req, err := merge(def, e, path)
		if err != nil {
			return out, err
		}
		out.requests = append(out.requests, req)
	}
	return out, nil
}
