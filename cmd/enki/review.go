package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/firacloudtech/enki/internal/hosted"
	"github.com/firacloudtech/enki/internal/review"
	"github.com/firacloudtech/enki/internal/scanner/sbom"
	"github.com/firacloudtech/enki/internal/version"
)

// errReviewIncomplete is returned when required coverage failed. It is distinct
// from the threshold exit because an incomplete comparison says nothing about
// whether the change is safe.
var errReviewIncomplete = errors.New("dependency review coverage is incomplete: this comparison is not a pass")

// newReviewClient is a test seam for the advisory source.
var newReviewClient = sbom.NewClient

type reviewCmdOptions struct {
	baseDir    string
	headDir    string
	baseCommit string
	headCommit string
	deps       string
	depth      int
	includeDev bool
	failOn     string
	asJSON     bool
	reportPath string
	upload     bool
	consent    bool
}

func newReviewCmd() *cobra.Command {
	o := &reviewCmdOptions{deps: "all", depth: 3, includeDev: true, failOn: "none"}
	cmd := &cobra.Command{
		Use:   "review",
		Short: "Compare two dependency snapshots and report what the change introduced",
		Long: "Reviews two checkouts of the same repository (base and head) against one\n" +
			"advisory view and classifies every affected dependency attribution as\n" +
			"introduced, existing, or resolved.\n\n" +
			"The review is read-only: it parses manifests and lockfiles under the two\n" +
			"directories, queries OSV once for their deduplicated package union, and never\n" +
			"installs dependencies or executes repository code. Machine state (OS package\n" +
			"inventory, global npm packages, installed node_modules) is excluded so both\n" +
			"sides describe the repository.\n\n" +
			"--base-commit and --head-commit record which revisions the directories hold.\n" +
			"They are supplied by whoever made the snapshots because a review never runs git\n" +
			"inside the tree under review.\n\n" +
			"--upload --consent stores the count-only summary in hosted review history\n" +
			"(ENKI_CLOUD_URL and ENKI_CLOUD_TOKEN). It sends no source, lockfile, package\n" +
			"list, or local path, costs no triage credit, and is separate from triage\n" +
			"consent. A failed upload is reported as a warning: it never changes the verdict\n" +
			"or the exit code of the local review.\n\n" +
			"Exit codes: 0 review passed, 1 introduced findings at or above --fail-on,\n" +
			"2 incomplete coverage or unusable input. An incomplete review is never a pass.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReview(cmd, o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.baseDir, "base-dir", "", "directory holding the comparison baseline (required)")
	f.StringVar(&o.headDir, "head-dir", "", "directory holding the reviewed revision (required)")
	f.StringVar(&o.baseCommit, "base-commit", "", "commit the base directory holds (7-64 character hex SHA)")
	f.StringVar(&o.headCommit, "head-commit", "", "commit the head directory holds (7-64 character hex SHA)")
	f.StringVar(&o.deps, "deps", "all", "dependency scope: all|ai")
	f.IntVar(&o.depth, "depth", 3, "directory walk depth per snapshot")
	f.BoolVar(&o.includeDev, "include-dev", true, "include dev dependencies")
	f.StringVar(&o.failOn, "fail-on", "none", "exit 1 when the change introduces a finding at or above this severity (critical|high|medium|low|info|none)")
	f.BoolVar(&o.asJSON, "json", false, "emit the versioned review result as JSON")
	f.StringVar(&o.reportPath, "report", "", "also write the human-readable summary to this file")
	f.BoolVar(&o.upload, "upload", false, "store the summary in hosted review history (requires --consent)")
	f.BoolVar(&o.consent, "consent", false, "confirm this review summary may be uploaded to hosted history (requires --upload)")
	return cmd
}

func runReview(cmd *cobra.Command, o *reviewCmdOptions) error {
	if o.baseDir == "" || o.headDir == "" {
		return errors.New("both --base-dir and --head-dir are required")
	}
	threshold, err := parseThreshold(o.failOn)
	if err != nil {
		return err
	}
	if o.deps != "all" && o.deps != "ai" {
		return fmt.Errorf("invalid --deps value %q (use all or ai)", o.deps)
	}
	if o.consent && !o.upload {
		return errors.New("--consent is only used with --upload")
	}
	// Resolved before the comparison: an upload nobody authorized is unusable
	// input, and discovering it after the work would report a review whose stated
	// outcome was never recorded.
	var client *hosted.Client
	if o.upload {
		if !o.consent {
			return errors.New("--upload requires --consent: confirm this review summary may be stored in hosted history")
		}
		client, err = hosted.New(hosted.ConfigFromEnv())
		if err != nil {
			return fmt.Errorf("%w\nhint: set ENKI_CLOUD_URL and ENKI_CLOUD_TOKEN (see docs/premium.md)", err)
		}
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()

	res, err := review.Run(ctx, review.Options{
		BaseDir:    o.baseDir,
		HeadDir:    o.headDir,
		BaseCommit: o.baseCommit,
		HeadCommit: o.headCommit,
		Deps:       o.deps,
		Depth:      o.depth,
		IncludeDev: o.includeDev,
		FailOn:     threshold,
		Client:     newReviewClient(),
	})
	if err != nil {
		return err
	}

	// stdout, not cmd.OutOrStdout(): the machine-readable result must stay parseable
	// when a caller redirects it, exactly like `scan --json`.
	w := os.Stdout
	if o.asJSON {
		if jerr := res.WriteJSON(w); jerr != nil {
			return jerr
		}
	} else if werr := res.Write(w); werr != nil {
		return werr
	}

	// Written before the verdict is turned into an exit code: a blocked or
	// incomplete review is exactly the case a CI annotation needs to describe.
	if o.reportPath != "" {
		if rerr := writeReviewReport(o.reportPath, res); rerr != nil {
			return rerr
		}
		fmt.Fprintf(os.Stderr, "review summary written to %s\n", o.reportPath)
	}

	// Last, and only ever a warning. Hosted history is an optional record of a
	// verdict that already stands: an upload failure must not turn a blocked or
	// incomplete review into a pass, and must not turn a clean one into a failure.
	if o.upload {
		if uerr := uploadReview(ctx, client, res, o); uerr != nil {
			fmt.Fprintf(os.Stderr, "warning: review history was not stored: %v\n", uerr)
		}
	}

	if res.Verdict.Status == review.VerdictIncomplete {
		return errReviewIncomplete
	}
	if res.Verdict.Tripped {
		return errThreshold
	}
	return nil
}

func writeReviewReport(path string, res *review.Result) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if werr := res.Write(f); werr != nil {
		f.Close()
		return werr
	}
	return f.Close()
}

// uploadReviewTimeout bounds only the request: the comparison has already run, and
// a slow or unreachable service must not hold a finished job open.
const uploadReviewTimeout = 45 * time.Second

func uploadReview(ctx context.Context, client *hosted.Client, res *review.Result, o *reviewCmdOptions) error {
	id, err := reviewUploadID()
	if err != nil {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, uploadReviewTimeout)
	defer cancel()
	ack, err := client.UploadReview(callCtx, reviewSummary(res, o, id), true)
	if err != nil {
		return err
	}
	if ack.Stored {
		fmt.Fprintf(os.Stderr, "review history: stored as %s until %s\n", ack.ID, ack.ExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Fprintf(os.Stderr, "review history: %s already stored with this outcome\n", ack.ID)
	}
	return nil
}

// reviewSummary projects the result onto the hosted history contract: counts and
// attribution metadata only. The item list, package inventory, manifest paths,
// and advisory text stay local, so an upload cannot carry repository content.
func reviewSummary(res *review.Result, o *reviewCmdOptions, id string) hosted.ReviewSummary {
	// Severity is tallied over the rendered items, so it is a lower bound when the
	// result truncated them. The truncated flag says so instead of presenting the
	// counts as complete.
	severity := make(map[string]int)
	for _, item := range res.Items {
		if item.Status == review.Introduced {
			severity[string(item.Severity)]++
		}
	}
	return hosted.ReviewSummary{
		Schema:      hosted.ReviewSummarySchema,
		ID:          id,
		ScannedWith: version.Version,
		CI:          reviewCIContext(),
		BaseCommit:  res.Base.Commit,
		HeadCommit:  res.Head.Commit,
		Deps:        o.deps,
		Complete:    res.Complete,
		Gaps:        len(res.Coverage),
		Verdict:     string(res.Verdict.Status),
		Introduced:  res.Counts.Introduced,
		Existing:    res.Counts.Existing,
		Resolved:    res.Counts.Resolved,
		Severity:    severity,
		Truncated:   res.Truncated,
	}
}

// The hosted service refuses a review summary whose CI fields are malformed.
// Matching its bounds here degrades one unusable runner variable to an omitted
// field instead of failing the whole upload.
var (
	ciRepoEnvRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
	ciBranchEnvRe = regexp.MustCompile(`^[A-Za-z0-9._/+-]{1,200}$`)
	ciCommitEnvRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

// reviewCIContext reads the GitHub Actions context. Every value is client-reported
// metadata, never verified provenance.
func reviewCIContext() *hosted.ReviewCI {
	ci := &hosted.ReviewCI{}
	if v := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY")); ciRepoEnvRe.MatchString(v) {
		ci.Repo = v
	}
	// On a pull_request run GITHUB_HEAD_REF is the source branch; GITHUB_REF_NAME
	// would be the merge ref, which describes no branch anyone works on.
	branch := strings.TrimSpace(os.Getenv("GITHUB_HEAD_REF"))
	if branch == "" {
		branch = strings.TrimSpace(os.Getenv("GITHUB_REF_NAME"))
	}
	if ciBranchEnvRe.MatchString(branch) {
		ci.Branch = branch
	}
	if v := strings.TrimSpace(os.Getenv("GITHUB_SHA")); ciCommitEnvRe.MatchString(v) {
		ci.Commit = strings.ToLower(v)
	}
	if *ci == (hosted.ReviewCI{}) {
		return nil
	}
	return ci
}

// reviewUploadID is the idempotency key for the stored summary. A GitHub Actions
// run attempt is a stable identity, so a re-run of an unchanged outcome updates the
// history instead of duplicating it; a locally minted id makes each manual review
// its own record.
func reviewUploadID() (string, error) {
	if run := envToken(os.Getenv("GITHUB_RUN_ID")); run != "" {
		attempt := envToken(os.Getenv("GITHUB_RUN_ATTEMPT"))
		if attempt == "" {
			attempt = "1"
		}
		return clipID("gha-" + run + "-" + attempt), nil
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return clipID("local-" + time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])), nil
}

// envToken keeps the characters an id may carry, so a runner variable can neither
// push the key past its bound nor smuggle a separator into it.
func envToken(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func clipID(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}
