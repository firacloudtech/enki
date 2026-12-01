package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/firacloudtech/enki/internal/review"
	"github.com/firacloudtech/enki/internal/scanner/sbom"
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
	deps       string
	depth      int
	includeDev bool
	failOn     string
	asJSON     bool
	reportPath string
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
			"Exit codes: 0 review passed, 1 introduced findings at or above --fail-on,\n" +
			"2 incomplete coverage or unusable input. An incomplete review is never a pass.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReview(cmd, o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.baseDir, "base-dir", "", "directory holding the comparison baseline (required)")
	f.StringVar(&o.headDir, "head-dir", "", "directory holding the reviewed revision (required)")
	f.StringVar(&o.deps, "deps", "all", "dependency scope: all|ai")
	f.IntVar(&o.depth, "depth", 3, "directory walk depth per snapshot")
	f.BoolVar(&o.includeDev, "include-dev", true, "include dev dependencies")
	f.StringVar(&o.failOn, "fail-on", "none", "exit 1 when the change introduces a finding at or above this severity (critical|high|medium|low|info|none)")
	f.BoolVar(&o.asJSON, "json", false, "emit the versioned review result as JSON")
	f.StringVar(&o.reportPath, "report", "", "also write the human-readable summary to this file")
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

	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()

	res, err := review.Run(ctx, review.Options{
		BaseDir:    o.baseDir,
		HeadDir:    o.headDir,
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
