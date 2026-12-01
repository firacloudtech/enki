package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/firacloudtech/enki/internal/finding"
	"github.com/firacloudtech/enki/internal/hosted"
	"github.com/firacloudtech/enki/internal/review"
	"github.com/firacloudtech/enki/internal/scanner/sbom"
)

// stubClient answers OSV from a fixed table, so the command is exercised without
// network access.
type stubClient struct {
	ids map[string][]string
	adv map[string]*sbom.Advisory
}

func (s *stubClient) QueryBatch(_ context.Context, qs []sbom.Query) ([][]string, error) {
	out := make([][]string, len(qs))
	for i, q := range qs {
		if ids, ok := s.ids[q.Name+"@"+q.Version]; ok {
			out[i] = ids
			continue
		}
		out[i] = []string{}
	}
	return out, nil
}

func (s *stubClient) Advisory(_ context.Context, id string) (*sbom.Advisory, error) {
	if a, ok := s.adv[id]; ok {
		return a, nil
	}
	return nil, errors.New("missing advisory " + id)
}

func (s *stubClient) Enrich(context.Context, []*sbom.Advisory) {}

func reviewFixture(t *testing.T, baseTorch, headTorch string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	head := filepath.Join(dir, "head")
	for _, s := range []struct{ root, pin string }{{base, baseTorch}, {head, headTorch}} {
		if err := os.MkdirAll(s.root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.root, "requirements.txt"), []byte(s.pin), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return base, head
}

func withStubClient(t *testing.T, c sbom.Client) {
	t.Helper()
	restore := newReviewClient
	newReviewClient = func() sbom.Client { return c }
	t.Cleanup(func() { newReviewClient = restore })
}

func runReviewCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "review-stdout")
	if err != nil {
		t.Fatal(err)
	}
	// The command writes its result to stdout, so the test swaps the file
	// descriptor rather than the cobra writers.
	restore := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = restore }()
	cmd := newRootCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"review"}, args...))
	execErr := cmd.Execute()
	if cerr := f.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	data, rerr := os.ReadFile(f.Name())
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(data), execErr
}

func TestReviewCommandReportsIntroducedFinding(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh, Fixed: []string{"2.2.0"}}},
	})
	base, head := reviewFixture(t, "langchain==1.0.0\n", "langchain==1.0.0\ntorch==2.0.1\n")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head)
	if err != nil {
		t.Fatalf("informational review must not fail: %v\n%s", err, out)
	}
	if !strings.Contains(out, "introduced 1") || !strings.Contains(out, "verdict: introduced") {
		t.Fatalf("summary missing the introduction:\n%s", out)
	}
	if strings.Contains(out, "incomplete") {
		t.Fatalf("complete review reported as incomplete:\n%s", out)
	}

	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--fail-on", "high")
	if !errors.Is(err, errThreshold) {
		t.Fatalf("err = %v, want the threshold exit:\n%s", err, out)
	}
	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--fail-on", "critical")
	if err != nil {
		t.Fatalf("a high introduction must not trip a critical gate: %v\n%s", err, out)
	}
}

func TestReviewCommandJSONCarriesTheVersionedResult(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	})
	base, head := reviewFixture(t, "torch==2.0.1\n", "torch==2.0.1\n")
	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res review.Result
	if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
		t.Fatalf("stdout is not the review document: %v\n%s", jerr, out)
	}
	if res.Schema != review.Schema {
		t.Fatalf("schema = %q, want %q", res.Schema, review.Schema)
	}
	if res.Counts.Existing != 1 || res.Counts.Introduced != 0 {
		t.Fatalf("counts = %+v: %+v", res.Counts, res.Items)
	}
}

func TestReviewCommandRejectsUnusableInput(t *testing.T) {
	withStubClient(t, &stubClient{})
	base, head := reviewFixture(t, "torch==2.0.1\n", "torch==2.0.1\n")

	if _, err := runReviewCmd(t, "--head-dir", head); err == nil {
		t.Fatal("a missing --base-dir must be an error")
	}
	if _, err := runReviewCmd(t, "--base-dir", filepath.Join(base, "absent"), "--head-dir", head); !errors.Is(err, review.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if _, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--fail-on", "bogus"); err == nil {
		t.Fatal("an invalid --fail-on value must be an error")
	}
	if _, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--deps", "cargo"); err == nil {
		t.Fatal("an invalid --deps value must be an error")
	}
}

// TestReviewCommandTreatsIncompleteCoverageAsNotAPass is the gating contract for
// CI: an unknown outcome must not look like a successful review.
func TestReviewCommandTreatsIncompleteCoverageAsNotAPass(t *testing.T) {
	withStubClient(t, unansweredClient{})
	base, head := reviewFixture(t, "torch==2.0.1\n", "torch==2.0.1\n")
	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--fail-on", "high")
	if !errors.Is(err, errReviewIncomplete) {
		t.Fatalf("err = %v, want the incomplete exit:\n%s", err, out)
	}
	if !strings.Contains(out, "verdict: incomplete") {
		t.Fatalf("summary does not state the incomplete verdict:\n%s", out)
	}
}

// TestReviewCommandWritesReportAlongsideAFailure covers the CI contract: the
// summary has to exist even when the process exits non-zero, and --json must not
// crowd it out of the artifact.
func TestReviewCommandWritesReportAlongsideAFailure(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh, Fixed: []string{"2.2.0"}}},
	})
	base, head := reviewFixture(t, "langchain==1.0.0\n", "torch==2.0.1\n")
	dir := t.TempDir()
	report := filepath.Join(dir, "enki-review.txt")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--fail-on", "high", "--json", "--report", report)
	if !errors.Is(err, errThreshold) {
		t.Fatalf("err = %v, want the threshold exit:\n%s", err, out)
	}
	var res review.Result
	if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
		t.Fatalf("stdout must stay pure JSON: %v\n%s", jerr, out)
	}
	data, rerr := os.ReadFile(report)
	if rerr != nil {
		t.Fatalf("report was not written: %v", rerr)
	}
	summary := string(data)
	if !strings.Contains(summary, "verdict: introduced") || !strings.Contains(summary, "torch@2.0.1") {
		t.Fatalf("report is not the human summary:\n%s", summary)
	}

	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--report", report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "verdict: introduced") {
		t.Fatalf("the introduction is still reported without a threshold gate:\n%s", out)
	}
	if data, rerr := os.ReadFile(report); rerr != nil || string(data) != out {
		t.Fatalf("report must match the plain summary: %v\n%s", rerr, data)
	}
}

// unansweredClient models an OSV batch response that omits a query.
type unansweredClient struct{}

func (unansweredClient) QueryBatch(_ context.Context, qs []sbom.Query) ([][]string, error) {
	if len(qs) == 0 {
		return [][]string{}, nil
	}
	return [][]string{nil}, nil
}

func (unansweredClient) Advisory(context.Context, string) (*sbom.Advisory, error) {
	return nil, errors.New("unreachable")
}

func (unansweredClient) Enrich(context.Context, []*sbom.Advisory) {}

func TestReviewCommandRecordsComparedRevisions(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	})
	base, head := reviewFixture(t, "langchain==1.0.0\n", "torch==2.0.1\n")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head,
		"--base-commit", "abc1234", "--head-commit", "DEF9999")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "revisions: base abc1234 · head def9999") {
		t.Fatalf("summary does not name the compared commits:\n%s", out)
	}
	if strings.Contains(out, "DEF9999") {
		t.Fatalf("commit labels must be normalized:\n%s", out)
	}

	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--base-commit", "main")
	if err == nil || !strings.Contains(err.Error(), "invalid --base-commit") {
		t.Fatalf("a ref is not a commit label: %v\n%s", err, out)
	}
}

// TestReviewCommandUploadRequiresItsOwnConsent covers the plan boundary: running a
// review, and even agreeing to a triage send, is not agreement to store history.
func TestReviewCommandUploadRequiresItsOwnConsent(t *testing.T) {
	withStubClient(t, &stubClient{})
	base, head := reviewFixture(t, "torch==2.0.1\n", "torch==2.0.1\n")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--upload")
	if err == nil || !strings.Contains(err.Error(), "--upload requires --consent") {
		t.Fatalf("err = %v, want the consent requirement:\n%s", err, out)
	}
	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--consent")
	if err == nil || !strings.Contains(err.Error(), "only used with --upload") {
		t.Fatalf("err = %v, want --consent to be meaningless without --upload:\n%s", err, out)
	}
	// An unconfigured account is unusable input, refused before the comparison runs.
	t.Setenv(hosted.EnvURL, "")
	t.Setenv(hosted.EnvToken, "")
	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--upload", "--consent")
	if err == nil || !strings.Contains(err.Error(), hosted.EnvURL) {
		t.Fatalf("err = %v, want the account hint:\n%s", err, out)
	}
}

type capturedUpload struct {
	calls int
	body  map[string]any
	auth  string
}

func uploadServer(t *testing.T, rec *capturedUpload, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.calls++
		rec.auth = r.Header.Get("Authorization")
		if r.Method != http.MethodPost || r.URL.Path != "/v1/reviews" {
			t.Errorf("upload request = %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("upload body: %v", err)
		}
		rec.body = body
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"stored":true,"id":"gha-7-1","digest":"` + strings.Repeat("a", 64) +
			`","expires_at":"2027-01-01T00:00:00Z","retention_days":30}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestReviewCommandUploadsOnlyAggregateCounts is the content boundary: the published
// summary is a trend record, so nothing that describes the repository's contents,
// layout, or dependency inventory may ride along.
func TestReviewCommandUploadsOnlyAggregateCounts(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	})
	base, head := reviewFixture(t, "langchain==1.0.0\n", "torch==2.0.1\n")
	rec := &capturedUpload{}
	srv := uploadServer(t, rec, http.StatusOK)
	t.Setenv(hosted.EnvURL, srv.URL)
	t.Setenv(hosted.EnvToken, "enki_secret")
	t.Setenv("GITHUB_RUN_ID", "7")
	t.Setenv("GITHUB_RUN_ATTEMPT", "1")
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	t.Setenv("GITHUB_REF_NAME", "feat/x")
	t.Setenv("GITHUB_SHA", "0123456789abcdef0123456789abcdef01234567")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head,
		"--base-commit", "abc1234", "--head-commit", "def9999",
		"--fail-on", "high", "--upload", "--consent")
	if !errors.Is(err, errThreshold) {
		t.Fatalf("err = %v, want the threshold exit to survive the upload:\n%s", err, out)
	}
	if rec.calls != 1 {
		t.Fatalf("upload calls = %d, want 1", rec.calls)
	}
	if rec.auth != "Bearer enki_secret" {
		t.Fatalf("authorization = %q", rec.auth)
	}
	for key, want := range map[string]any{
		"schema":      hosted.ReviewSummarySchema,
		"id":          "gha-7-1",
		"consent":     true,
		"complete":    true,
		"verdict":     "introduced",
		"deps":        "all",
		"introduced":  float64(1),
		"existing":    float64(0),
		"base_commit": "abc1234",
		"head_commit": "def9999",
	} {
		if got := rec.body[key]; got != want {
			t.Fatalf("body[%q] = %#v, want %#v (body: %v)", key, got, want, rec.body)
		}
	}
	if sev, ok := rec.body["severity"].(map[string]any); !ok || sev["HIGH"] != float64(1) {
		t.Fatalf("severity counts = %#v", rec.body["severity"])
	}
	if ci, ok := rec.body["ci"].(map[string]any); !ok || ci["repo"] != "acme/app" || ci["commit"] != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("ci context = %#v", rec.body["ci"])
	}
	// Nothing repository-shaped may be uploaded.
	for _, forbidden := range []string{"items", "findings", "payload", "packages", "path", "base_dir", "head_dir", "manifest", "evidence", "source", "lockfile", "coverage"} {
		for key := range rec.body {
			if strings.Contains(strings.ToLower(key), forbidden) {
				t.Fatalf("upload carried %q, which exposes repository detail", key)
			}
		}
	}
	if strings.Contains(out, "enki_secret") {
		t.Fatal("stdout leaked the account token")
	}

	report := filepath.Join(t.TempDir(), "enki-review.txt")
	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", head, "--report", report, "--upload", "--consent")
	if err != nil {
		t.Fatal(err)
	}
	data, rerr := os.ReadFile(report)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(data), "enki_secret") || strings.Contains(out, "enki_secret") {
		t.Fatal("a report must not carry the account token")
	}
}

// TestReviewCommandUploadFailureKeepsTheVerdict is the exit-code contract: hosted
// history is an optional record, so it may neither mask a blocked review nor turn an
// incomplete one into a pass.
func TestReviewCommandUploadFailureKeepsTheVerdict(t *testing.T) {
	withStubClient(t, &stubClient{
		ids: map[string][]string{"torch@2.0.1": {"GHSA-T"}},
		adv: map[string]*sbom.Advisory{"GHSA-T": {ID: "GHSA-T", Severity: finding.SeverityHigh}},
	})
	base, head := reviewFixture(t, "langchain==1.0.0\n", "torch==2.0.1\n")
	rec := &capturedUpload{}
	srv := uploadServer(t, rec, http.StatusInternalServerError)
	t.Setenv(hosted.EnvURL, srv.URL)
	t.Setenv(hosted.EnvToken, "enki_secret")

	out, err := runReviewCmd(t, "--base-dir", base, "--head-dir", head,
		"--fail-on", "high", "--upload", "--consent")
	if !errors.Is(err, errThreshold) {
		t.Fatalf("err = %v, want the local verdict to stand:\n%s", err, out)
	}
	if !strings.Contains(out, "verdict: introduced") {
		t.Fatalf("summary lost the verdict: %s", out)
	}

	// A clean review is not failed by an unreachable service either.
	rec2 := &capturedUpload{}
	srv2 := uploadServer(t, rec2, http.StatusPaymentRequired)
	t.Setenv(hosted.EnvURL, srv2.URL)
	out, err = runReviewCmd(t, "--base-dir", base, "--head-dir", base, "--upload", "--consent")
	if err != nil {
		t.Fatalf("an upload failure must not change a passing review: %v\n%s", err, out)
	}
	if !strings.Contains(out, "verdict: clear") {
		t.Fatalf("expected a clear verdict: %s", out)
	}
}
