package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/firacloudtech/enki/internal/ai"
)

func testPayload() *ai.Payload {
	return &ai.Payload{
		RubricVersion: ai.RubricVersion,
		Findings: []ai.PayloadFinding{{
			ID: "f1", RuleID: "SEC-001", Module: "secrets",
			Severity: "high", Confidence: "high", Title: "provider key in .env",
		}},
	}
}

func newTestClient(t *testing.T, h http.Handler, token string) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: srv.URL + "/", Token: token})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestTriageSuccess(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/triage" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer enki_test" {
			t.Errorf("authorization = %q", got)
		}
		if r.Header.Get("X-Enki-Provider-Key") != "" {
			t.Errorf("unexpected provider key header")
		}
		if r.Header.Get("User-Agent") == "" {
			t.Errorf("missing user agent")
		}
		var body struct {
			Payload *ai.Payload `json:"payload"`
			Consent bool        `json:"consent"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
			return
		}
		if !body.Consent {
			t.Errorf("consent = false")
		}
		if body.Payload == nil || len(body.Payload.Findings) != 1 {
			t.Errorf("payload = %+v", body.Payload)
		}
		writeJSON(w, 200, map[string]any{
			"result": map[string]any{
				"summary": "ok", "top": []any{}, "rubric_version": ai.RubricVersion,
				"findings_sent": 1,
				"cost":          map[string]any{"model": "m", "usd": 0.02, "metered": true},
			},
			"usage":  map[string]any{"plan": "pro", "remaining": 299},
			"cached": true,
		})
	})
	c := newTestClient(t, handler, "enki_test")

	res, usage, cached, err := c.Triage(context.Background(), testPayload(), true, "")
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if !cached {
		t.Errorf("cached = false")
	}
	if usage.Plan != "pro" || usage.Remaining != 299 {
		t.Errorf("usage = %+v", usage)
	}
	if res.Summary != "ok" || res.FindingsSent != 1 {
		t.Errorf("result = %+v", res)
	}
	if res.Cost.USD != 0 {
		t.Errorf("server-side cost leaked: %v", res.Cost.USD)
	}
}

func TestTriageBYOK(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Enki-Provider-Key"); got != "sk-user" {
			t.Errorf("provider key = %q", got)
		}
		writeJSON(w, 200, map[string]any{
			"result": map[string]any{
				"summary": "ok", "top": []any{}, "findings_sent": 1,
				"cost": map[string]any{"model": "m", "usd": 0.02, "metered": true},
			},
			"usage": map[string]any{"plan": "free", "remaining": 3, "free_quota": 3},
		})
	})
	c := newTestClient(t, handler, "enki_test")

	res, _, _, err := c.Triage(context.Background(), testPayload(), true, "sk-user")
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if res.Cost.USD != 0.02 {
		t.Errorf("BYOK cost = %v", res.Cost.USD)
	}
}

func TestTriageRequiresConsent(t *testing.T) {
	hits := 0
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), false, "")
	if !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("err = %v", err)
	}
	if hits != 0 {
		t.Errorf("server called %d times", hits)
	}
}

func TestTriageUnauthorized(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
	}), "enki_secret_token")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "enki_secret_token") {
		t.Errorf("error leaks token: %v", err)
	}
}

func TestTriageQuota(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{
			"error":   "free triage quota exhausted",
			"upgrade": "subscribe to Pro",
			"usage":   map[string]any{"plan": "free", "remaining": 0, "free_quota": 3},
		})
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	var q *QuotaError
	if !errors.As(err, &q) {
		t.Fatalf("err = %v", err)
	}
	if q.Upgrade != "subscribe to Pro" || q.Usage.Plan != "free" || q.Usage.FreeQuota != 3 {
		t.Errorf("quota error = %+v", q)
	}
}

func TestTriageBadRequest(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enki report"})
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	var api *APIError
	if !errors.As(err, &api) || api.Status != 400 || api.Message != "invalid enki report" {
		t.Fatalf("err = %v", err)
	}
}

func TestTriageServerError(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "provider unavailable"})
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	var api *APIError
	if !errors.As(err, &api) || api.Status != 502 {
		t.Fatalf("err = %v", err)
	}
}

func TestTriageMalformedJSON(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":`))
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	if err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("err = %v", err)
	}
}

func TestTriageResponseTooLarge(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBytes+1)))
	}), "enki_test")

	_, _, _, err := c.Triage(context.Background(), testPayload(), true, "")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

func TestUsage(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/usage" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		writeJSON(w, 200, map[string]any{"plan": "team", "remaining": 1000, "org": "acme"})
	}), "enki_test")

	u, err := c.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if u.Plan != "team" || u.Remaining != 1000 || u.Org != "acme" {
		t.Errorf("usage = %+v", u)
	}
}

func TestNewValidation(t *testing.T) {
	cases := []Config{
		{Token: "t"},
		{BaseURL: "ftp://example.com", Token: "t"},
		{BaseURL: "https://", Token: "t"},
		{BaseURL: "https://example.com"},
	}
	for _, cfg := range cases {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) succeeded, want error", cfg)
		}
	}
}

func TestNoRedirects(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
	}))
	defer target.Close()
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}), "enki_test")

	_, err := c.Usage(context.Background())
	var api *APIError
	if !errors.As(err, &api) || api.Status != http.StatusFound {
		t.Fatalf("err = %v", err)
	}
	if followed {
		t.Errorf("redirect was followed")
	}
}

func reviewSummaryFixture() ReviewSummary {
	return ReviewSummary{
		Schema:      ReviewSummarySchema,
		ID:          "gha-1234567890-1",
		ScannedWith: "0.5.4-dev",
		CI:          &ReviewCI{Repo: "acme/app", Branch: "feat/x", Commit: "abc1234"},
		BaseCommit:  "1111111",
		HeadCommit:  "2222222",
		Deps:        "all",
		Complete:    true,
		Gaps:        0,
		Verdict:     "introduced",
		Introduced:  2,
		Existing:    1,
		Resolved:    3,
		Severity:    map[string]int{"HIGH": 1, "CRITICAL": 1},
		Truncated:   true,
	}
}

func TestUploadReviewSuccess(t *testing.T) {
	type captured struct {
		keys []string
		req  reviewUploadRequest
		auth string
		path string
	}
	var got captured
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.path = r.Method + " " + r.URL.Path
		got.auth = r.Header.Get("Authorization")
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Errorf("body is not JSON: %v", err)
		}
		for k := range raw {
			got.keys = append(got.keys, k)
		}
		dec := json.NewDecoder(bytes.NewReader(mustBytes(t, raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&got.req); err != nil {
			t.Errorf("body does not match the service allowlist: %v", err)
		}
		writeJSON(w, http.StatusOK, ReviewAck{
			Stored: true, ID: "gha-1234567890-1", Digest: strings.Repeat("d", 64),
			ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), RetentionDays: 30,
		})
	})
	c := newTestClient(t, handler, "enki_test")

	ack, err := c.UploadReview(context.Background(), reviewSummaryFixture(), true)
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "POST /v1/reviews" {
		t.Fatalf("request = %s", got.path)
	}
	if got.auth != "Bearer enki_test" {
		t.Fatalf("authorization = %q", got.auth)
	}
	// The service refuses a body with unknown keys, so the client's field set is
	// the contract. This list mirrors the allowlist in the enki-cloud review upload
	// handler; a drift breaks every upload against the service.
	sort.Strings(got.keys)
	want := []string{"base_commit", "ci", "complete", "consent", "deps", "existing", "gaps",
		"head_commit", "id", "introduced", "resolved", "scanned_with", "schema", "severity", "truncated", "verdict"}
	if strings.Join(got.keys, ",") != strings.Join(want, ",") {
		t.Fatalf("body keys = %v, want %v", got.keys, want)
	}
	if !got.req.Consent {
		t.Fatal("consent must be asserted in the request body")
	}
	if got.req.Schema != ReviewSummarySchema || got.req.ID != "gha-1234567890-1" || got.req.Introduced != 2 {
		t.Fatalf("req = %+v", got.req)
	}
	if ack.Stored != true || ack.RetentionDays != 30 || !ack.ExpiresAt.UTC().Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("ack = %+v", ack)
	}
}

// TestUploadReviewConsentIsSeparate is the plan's boundary: agreeing to a triage
// send is not agreeing to keep review history, so the flag cannot be inherited.
func TestUploadReviewConsentIsSeparate(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an unconsented upload must not reach the service")
	}), "enki_test")
	_, err := c.UploadReview(context.Background(), reviewSummaryFixture(), false)
	if !errors.Is(err, ErrReviewConsent) {
		t.Fatalf("err = %v, want ErrReviewConsent", err)
	}
}

func TestUploadReviewErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		check  func(*testing.T, error)
	}{
		{"quota", http.StatusPaymentRequired, `{"error":"review history requires a Pro, Team, or Enterprise plan","upgrade":"subscribe to Pro","usage":{"plan":"free","remaining":0}}`,
			func(t *testing.T, err error) {
				var q *QuotaError
				if !errors.As(err, &q) || q.Usage.Plan != "free" || !strings.Contains(q.Error(), "subscribe to Pro") {
					t.Fatalf("err = %v", err)
				}
			}},
		{"conflict", http.StatusConflict, `{"error":"review id is already stored with a different outcome"}`,
			func(t *testing.T, err error) {
				var ae *APIError
				if !errors.As(err, &ae) || ae.Status != http.StatusConflict {
					t.Fatalf("err = %v, want a 409 APIError", err)
				}
			}},
		{"unauthorized", http.StatusUnauthorized, `{"error":"bad token"}`,
			func(t *testing.T, err error) {
				if !errors.Is(err, ErrUnauthorized) {
					t.Fatalf("err = %v", err)
				}
			}},
		{"rejected", http.StatusBadRequest, `{"error":"unsupported review schema"}`,
			func(t *testing.T, err error) {
				var ae *APIError
				if !errors.As(err, &ae) || !strings.Contains(ae.Message, "schema") {
					t.Fatalf("err = %v", err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, tc.status, json.RawMessage(tc.body))
			}), "enki_test")
			_, err := c.UploadReview(context.Background(), reviewSummaryFixture(), true)
			if err == nil {
				t.Fatal("want an error")
			}
			tc.check(t, err)
		})
	}
}

// TestUploadReviewOversizedFailsLocally protects the 16 KiB service bound without
// putting the summary content anywhere near the network.
func TestUploadReviewOversizedFailsLocally(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an oversized summary must not be sent")
	}), "enki_test")
	s := reviewSummaryFixture()
	s.Severity = map[string]int{}
	for i := 0; i < 4000; i++ {
		s.Severity[fmt.Sprintf("SEV-%04d", i)] = i
	}
	_, err := c.UploadReview(context.Background(), s, true)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want the size limit error", err)
	}
}

func mustBytes(t *testing.T, m map[string]json.RawMessage) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
