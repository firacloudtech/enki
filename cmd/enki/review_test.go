package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/firacloudtech/enki/internal/finding"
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
