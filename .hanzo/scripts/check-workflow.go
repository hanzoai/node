// Offline review tool. Run from a trusted local Hanzo Git checkout as in
// .hanzo/README.md. Parse and evaluate only. Never execute the workflow.
package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"hanzo.ai/git/modules/actions/jobparser"
)

func require(ok bool, why string) {
	if !ok {
		fmt.Fprintln(os.Stderr, why)
		os.Exit(1)
	}
}

func main() {
	require(len(os.Args) == 2, "expected path to cicd.yml")
	raw, err := os.ReadFile(os.Args[1])
	require(err == nil, "read workflow")
	lower := strings.ToLower(string(raw))
	for _, s := range []string{"secrets", "github.token", "gh_pat", "gpg", "aws_", "publish.sh", "sign.sh", "upload-artifact"} {
		require(!strings.Contains(lower, s), "unexpected credential or publication reference")
	}
	jobs, err := jobparser.Parse(raw)
	require(err == nil && len(jobs) == 7, "expected gate, five builds and release hold")
	want := map[string]int{"gate/linux-amd64": 1, "build/linux-amd64": 1, "build/linux-arm64": 1, "build-darwin/linux-amd64/amd64": 1, "build-darwin/linux-amd64/arm64": 1, "build-windows/linux-amd64": 1, "release/linux-amd64": 1}
	for _, w := range jobs {
		var perms map[string]string
		require(w.RawPermissions.Decode(&perms) == nil && maps.Equal(perms, map[string]string{"contents": "read"}), "expected read-only contents")
		id, j := w.Job()
		require(len(j.RunsOn()) == 1 && j.RawSecrets.Kind == 0 && j.RawPermissions.Kind == 0 && j.Uses == "" && len(j.Steps) > 0, "unexpected job configuration")
		key := id + "/" + j.RunsOn()[0]
		if id == "build-darwin" {
			var matrix map[string][]string
			require(j.Strategy.RawMatrix.Decode(&matrix) == nil && len(matrix["arch"]) == 1, "invalid Darwin matrix")
			key += "/" + matrix["arch"][0]
		}
		want[key]--
		require(j.GetContinueOnError() == (id == "build-windows"), "only Windows may be advisory")
		if id == "release" {
			require(slices.Equal(j.Needs(), []string{"build", "build-darwin", "build-windows"}) && len(j.Steps) == 1 && j.Steps[0].Uses == "" && j.Steps[0].If.Kind == 0 && strings.HasSuffix(strings.TrimSpace(j.Steps[0].Run), "\nexit 1"), "release must refuse publication")
			results := map[string]*jobparser.JobResult{}
			for _, name := range j.Needs() {
				results[name] = &jobparser.JobResult{Result: "success"}
			}
			for ref, hold := range map[string]bool{"refs/heads/main": false, "refs/pull/1/head": false, "refs/tags/v1.2.3": true} {
				active, err := jobparser.EvaluateJobIfExpression(id, j, map[string]any{"ref": ref}, results, nil, nil)
				require(err == nil && active == hold, "incorrect release hold for "+ref)
			}
			continue
		}
		require(j.If.Kind == 0, "conditional source job")
		if id != "gate" {
			require(slices.Equal(j.Needs(), []string{"gate"}), "build must follow gate")
		}
		checkout := j.Steps[0]
		require(checkout.Uses == "actions/checkout@v4" && checkout.If.Kind == 0 && maps.Equal(checkout.With, map[string]string{"fetch-depth": "1", "persist-credentials": "false"}), "unexpected checkout")
		for _, step := range j.Steps[1:] {
			require(step.Uses == "", "unexpected action")
		}
		last := j.Steps[len(j.Steps)-1]
		require(last.If.Kind == 0 && strings.Contains(last.Run, map[string]string{"gate": "cargo test --release --locked", "build": "bash .hanzo/scripts/build.sh ", "build-darwin": "bash .hanzo/scripts/build-darwin.sh ", "build-windows": "bash .hanzo/scripts/build-windows.sh"}[id]), "missing required source step")
	}
	for key, n := range want {
		require(n == 0, "invalid matrix for "+key)
	}
	fmt.Println("Factory parser verified gate, five source builds and tag hold")
}
