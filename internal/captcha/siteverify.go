package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Provider verify endpoints, as their documentation lists them.
const (
	turnstileURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	hcaptchaURL  = "https://api.hcaptcha.com/siteverify"
	recaptchaURL = "https://www.google.com/recaptcha/api/siteverify"
)

// DefaultRecaptchaMinScore is the reCAPTCHA v3 threshold when none is given.
const DefaultRecaptchaMinScore = 0.5

// maxAnswerBytes bounds a provider response.
const maxAnswerBytes = 64 << 10

type siteVerify struct {
	name, endpoint, secret string
	client                 *http.Client
	checkAction            bool
	// minScore above zero requires a score at least this high.
	minScore float64
}

// String keeps the secret out of logs that print the verifier.
func (v *siteVerify) String() string { return "captcha:" + v.name }

// GoString does the same for the %#v verb.
func (v *siteVerify) GoString() string { return v.String() }

func newSiteVerify(v siteVerify, client *http.Client) (*siteVerify, error) {
	if v.secret == "" {
		return nil, fmt.Errorf("theauth: %s captcha needs a secret", v.name)
	}
	c := http.Client{}
	if client != nil {
		c = *client
	}
	// A redirect would repost the secret somewhere else.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	v.client = &c
	return &v, nil
}

// NewTurnstile verifies Cloudflare Turnstile tokens.
func NewTurnstile(secret string, client *http.Client) (Verifier, error) {
	v, err := newSiteVerify(siteVerify{name: "turnstile", endpoint: turnstileURL, secret: secret, checkAction: true}, client)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// NewHCaptcha verifies hCaptcha tokens. hCaptcha has no action to check.
func NewHCaptcha(secret string, client *http.Client) (Verifier, error) {
	v, err := newSiteVerify(siteVerify{name: "hcaptcha", endpoint: hcaptchaURL, secret: secret}, client)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// NewRecaptcha verifies reCAPTCHA v3 tokens with a score of at least minScore.
func NewRecaptcha(secret string, minScore float64, client *http.Client) (Verifier, error) {
	if minScore == 0 {
		minScore = DefaultRecaptchaMinScore
	}
	if minScore < 0 || minScore > 1 {
		return nil, errors.New("theauth: reCAPTCHA minimum score must be between 0 and 1")
	}
	v, err := newSiteVerify(siteVerify{name: "recaptcha", endpoint: recaptchaURL, secret: secret, checkAction: true, minScore: minScore}, client)
	if err != nil {
		return nil, err
	}
	return v, nil
}

type answer struct {
	Success    bool     `json:"success"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
	Score      *float64 `json:"score"`
	ErrorCodes []string `json:"error-codes"`
}

// Verify posts the token to the provider and checks the answer.
func (v *siteVerify) Verify(ctx context.Context, in Input) error {
	if in.Token == "" {
		return errors.New("theauth: captcha token is empty")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	got, err := v.ask(ctx, in)
	if err != nil {
		return err
	}
	switch {
	case !got.Success:
		codes := strings.Join(got.ErrorCodes, ",")
		if slices.ContainsFunc(got.ErrorCodes, func(c string) bool { return strings.HasSuffix(c, "-input-secret") }) {
			slog.Error("theauth captcha: the provider refused the secret", "provider", v.name)
		}
		return fmt.Errorf("theauth: %s captcha rejected: %q", v.name, codes)
	case in.Hostname != "" && !strings.EqualFold(got.Hostname, in.Hostname):
		return fmt.Errorf("theauth: %s captcha solved on another hostname", v.name)
	case v.checkAction && in.Action != "" && got.Action != in.Action:
		return fmt.Errorf("theauth: %s captcha issued for another action", v.name)
	case v.minScore > 0 && (got.Score == nil || *got.Score < v.minScore):
		return fmt.Errorf("theauth: %s captcha score missing or below the minimum", v.name)
	}
	return nil
}

func (v *siteVerify) ask(ctx context.Context, in Input) (answer, error) {
	var got answer
	form := url.Values{"secret": {v.secret}, "response": {in.Token}}
	if in.RemoteIP != "" {
		form.Set("remoteip", in.RemoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return got, unavailable("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.client.Do(req)
	if err != nil {
		return got, unavailable("call %s: %w", v.name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	// 429 is a rejection: anyone can spend the quota, and that must not let FailOpen wave them in.
	case resp.StatusCode >= http.StatusInternalServerError:
		return got, unavailable("%s answered %d", v.name, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return got, fmt.Errorf("theauth: %s answered %d", v.name, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswerBytes)).Decode(&got); err != nil {
		return got, unavailable("%s sent an unreadable answer", v.name)
	}
	return got, nil
}
