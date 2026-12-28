//go:build linux || darwin

package computecontainer_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const custodyRepo = "GoCodeAlone/workflow-plugin-compute-container"
const custodyTag = "v0.6.0"
const custodyCommit = "d55be99b5efee2cbb02808b3ce9f19ad7b81625e"
const custodyTree = "702094a297ce3714702b0dcc84106da6be7f485e"

type custodyAsset struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Digest string `json:"digest"`
	ID     int    `json:"id"`
	State  string `json:"state"`
}

func TestReleaseDraftCustody(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, ".github", "scripts", "qualify-release-draft.sh")
	if _, err := os.Stat(helper); err != nil {
		t.Fatalf("missing real draft-only custody helper: %v", err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	// Only these explicitly resolved local commands can be executed via PATH.
	// In particular, never inherit a directory containing a real gh.
	tools := map[string]string{}
	for _, name := range []string{"bash", "jq", "sha256sum", "sha1sum", "cat", "mkdir", "mktemp", "rm", "ln", "sort", "cmp", "find", "basename", "dirname", "sed", "awk", "grep", "cut", "tr", "head", "tail", "stat", "readlink", "realpath", "wc", "timeout"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		path, err = filepath.Abs(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("invalid fixture tool %s: %v", name, err)
		}
		tools[name] = path
	}
	// The synthetic provider attests the exact local workflow bytes, never
	// an expected-blob override supplied to the production helper.
	workflowBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	object := exec.Command(tools["sha1sum"])
	object.Stdin = io.MultiReader(strings.NewReader(fmt.Sprintf("blob %d\x00", len(workflowBytes))), strings.NewReader(string(workflowBytes)))
	objectBytes, err := object.Output()
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(objectBytes))
	if len(fields) != 2 || !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(fields[0]) {
		t.Fatal("invalid workflow object identity")
	}
	workflowBlob := fields[0]
	// Inert asset byte fixtures, not tarballs and not archive qualification.
	for _, name := range []string{
		"exact", "wrong-event", "wrong-repo", "wrong-workflow-ref", "wrong-workflow-sha",
		"wrong-attempt", "missing-gh", "nonexec-gh", "moved-tag", "unsigned-source", "wrong-main", "wrong-workflow-blob",
		"bad-checksum", "extra-local", "missing-local", "duplicate-draft", "already-published",
		"prerelease", "wrong-asset-digest", "wrong-asset-size", "extra-asset", "wrong-asset-state",
		"duplicate-asset-id", "changed-draft-id", "changed-asset-id",
		"tag-multidoc", "main-multidoc", "commit-multidoc", "workflow-multidoc", "list-multidoc", "draft-multidoc",
		"annotated-exact", "annotated-wrong-object", "annotated-wrong-tag", "annotated-wrong-target", "annotated-nested", "annotated-multidoc",
		"missing-preflight", "changed-preflight", "preflight-existing-draft", "preflight-existing-published", "preflight-wrong-main", "preflight-wrong-attempt", "preflight-unsigned-source", "preflight-wrong-workflow-blob", "preflight-list-multidoc", "preflight-duplicate-pages", "preflight-malformed-page", "preflight-missing-timeout", "preflight-timeout", "preflight-wrong-event", "preflight-wrong-repo", "preflight-wrong-workflow-ref", "preflight-wrong-workflow-sha", "preflight-moved-tag", "preflight-incomplete-list",
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			dist, bin, temp := filepath.Join(work, "dist"), filepath.Join(work, "bin"), filepath.Join(work, "temp")
			for _, dir := range []string{dist, bin, temp} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(work, ".github", "workflows"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(work, ".github", "workflows", "release.yml"), workflowBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			for name, path := range tools {
				if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, data string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(work, path), []byte(data), mode); err != nil {
					t.Fatal(err)
				}
			}
			putJSON := func(path string, v any) {
				t.Helper()
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				write(path, string(b)+"\n", 0o600)
			}
			hash := func(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }
			var assets []custodyAsset
			var rows []string
			for _, osName := range []string{"darwin", "linux", "windows"} {
				for _, arch := range []string{"amd64", "arm64"} {
					file := "workflow-plugin-compute-container-" + osName + "-" + arch + ".tar.gz"
					data := "inert-" + file + "\n"
					write("dist/"+file, data, 0o600)
					rows = append(rows, hash(data)+"  "+file)
					assets = append(assets, custodyAsset{file, len(data), "sha256:" + hash(data), 100 + len(assets), "uploaded"})
				}
			}
			sums := strings.Join(rows, "\n") + "\n"
			write("dist/checksums.txt", sums, 0o600)
			assets = append(assets, custodyAsset{"checksums.txt", len(sums), "sha256:" + hash(sums), 106, "uploaded"})
			sort.Slice(assets, func(i, j int) bool { return assets[i].Name < assets[j].Name })
			published, prerelease := false, false
			switch name {
			case "bad-checksum":
				write("dist/checksums.txt", sums+"bad\n", 0o600)
			case "extra-local":
				write("dist/unexpected.tar.gz", "inert", 0o600)
			case "missing-local":
				if err := os.Remove(filepath.Join(dist, assets[1].Name)); err != nil {
					t.Fatal(err)
				}
			case "already-published":
				published = true
			case "prerelease":
				prerelease = true
			case "wrong-asset-digest":
				assets[1].Digest = "sha256:" + strings.Repeat("f", 64)
			case "wrong-asset-size":
				assets[1].Size++
			case "extra-asset":
				assets = append(assets, custodyAsset{"extra", 1, "sha256:" + strings.Repeat("1", 64), 107, "uploaded"})
			case "wrong-asset-state":
				assets[1].State = "new"
			case "duplicate-asset-id":
				assets[1].ID = assets[0].ID
			}
			draft := map[string]any{"id": 42, "tag_name": custodyTag, "draft": !published, "prerelease": prerelease, "assets": assets}
			list := []any{draft}
			if name == "duplicate-draft" {
				list = append(list, draft)
			}
			putJSON("list.json", [][]any{list})
			if name == "changed-draft-id" {
				draft["id"] = 43
			}
			if name == "changed-asset-id" {
				assets[1].ID = 999
			}
			putJSON("draft.json", draft)
			tagSHA, mainSHA, wfBlob := custodyCommit, custodyCommit, workflowBlob
			signed := true
			switch name {
			case "moved-tag", "preflight-moved-tag":
				tagSHA = strings.Repeat("a", 40)
			case "wrong-main", "preflight-wrong-main":
				mainSHA = strings.Repeat("b", 40)
			case "unsigned-source", "preflight-unsigned-source":
				signed = false
			case "wrong-workflow-blob", "preflight-wrong-workflow-blob":
				wfBlob = strings.Repeat("c", 40)
			}
			annotatedObject := strings.Repeat("e", 40)
			tagKind := "commit"
			if strings.HasPrefix(name, "annotated-") {
				tagKind, tagSHA = "tag", annotatedObject
			}
			putJSON("tag.json", map[string]any{"ref": "refs/tags/" + custodyTag, "object": map[string]string{"type": tagKind, "sha": tagSHA}})
			annotation := map[string]any{"sha": annotatedObject, "tag": custodyTag, "object": map[string]string{"type": "commit", "sha": custodyCommit}}
			switch name {
			case "annotated-wrong-object":
				annotation["sha"] = strings.Repeat("f", 40)
			case "annotated-wrong-tag":
				annotation["tag"] = "v0.6.1"
			case "annotated-wrong-target":
				annotation["object"].(map[string]string)["sha"] = strings.Repeat("f", 40)
			case "annotated-nested":
				annotation["object"].(map[string]string)["type"] = "tag"
			}
			putJSON("annotated.json", annotation)
			putJSON("main.json", map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": mainSHA}})
			putJSON("commit.json", map[string]any{"sha": custodyCommit, "tree": map[string]string{"sha": custodyTree}, "verification": map[string]any{"verified": signed}})
			putJSON("workflow.json", map[string]any{"type": "file", "path": ".github/workflows/release.yml", "sha": wfBlob})
			// Only the exact read-only route vocabulary exists. No real gh
			// access, token, service network or release publication.
			write("bin/gh", "#!/bin/sh\n"+`
set -eu
printf '%s\n' "$*" >> "$CUSTODY_CALLS"
# Check argument cardinality as well as the exact read-only route vocabulary.
bad() { printf 'unexpected gh operation\n' >&2; exit 42; }
case "$#" in
  4) ;;
  6) [ "$4" = --paginate ] && [ "$5" = --slurp ] || bad ;;
  *) bad ;;
esac
[ "$1" = api ] && [ "$2" = --method ] && [ "$3" = GET ] || bad
case "$#:$*" in
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/git/ref/tags/v0.6.0") file=tag ;;
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/git/ref/heads/main") file=main ;;
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/git/tags/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee") file=annotated ;;
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/git/commits/d55be99b5efee2cbb02808b3ce9f19ad7b81625e") file=commit ;;
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/contents/.github/workflows/release.yml?ref=d55be99b5efee2cbb02808b3ce9f19ad7b81625e") file=workflow ;;
  "6:api --method GET --paginate --slurp repos/GoCodeAlone/workflow-plugin-compute-container/releases?per_page=100") file=list ;;
  "4:api --method GET repos/GoCodeAlone/workflow-plugin-compute-container/releases/42") file=draft ;;
  *) bad ;;
esac
cat "$CUSTODY_FIXTURES/$file.json"
if [ "$file" = list ] && [ -f "$CUSTODY_FIXTURES/partial-list" ]; then exit 1; fi
`, 0o700)
			event, repo, wfRef, wfSHA, attempt := "push", custodyRepo, custodyRepo+"/.github/workflows/release.yml@refs/tags/"+custodyTag, custodyCommit, "1"
			switch name {
			case "wrong-event", "preflight-wrong-event":
				event = "workflow_dispatch"
			case "wrong-repo", "preflight-wrong-repo":
				repo = "GoCodeAlone/other"
			case "wrong-workflow-ref", "preflight-wrong-workflow-ref":
				wfRef = custodyRepo + "/.github/workflows/release.yml@refs/heads/main"
			case "wrong-workflow-sha", "preflight-wrong-workflow-sha":
				wfSHA = strings.Repeat("d", 40)
			case "wrong-attempt", "preflight-wrong-attempt":
				attempt = "2"
			}
			call := func(mode, event, repo, wfRef, wfSHA, attempt string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, bash, helper, mode)
				cmd.Dir = work
				cmd.Env = []string{
					"PATH=" + bin, "HOME=" + work, "LANG=C", "LC_ALL=C",
					"GITHUB_EVENT_NAME=" + event, "GITHUB_REPOSITORY=" + repo,
					"GITHUB_REF=refs/tags/" + custodyTag, "GITHUB_REF_NAME=" + custodyTag,
					"GITHUB_SHA=" + custodyCommit, "GITHUB_WORKFLOW_REF=" + wfRef, "GITHUB_WORKFLOW_SHA=" + wfSHA,
					"GITHUB_RUN_ID=123", "GITHUB_RUN_ATTEMPT=" + attempt, "GITHUB_JOB=release", "RUNNER_TEMP=" + temp,
					"CUSTODY_FIXTURES=" + work, "CUSTODY_CALLS=" + filepath.Join(work, "calls"),
				}
				output, err := cmd.CombinedOutput()
				if ctx.Err() != nil {
					t.Fatal("fixture deadline, not custody refusal")
				}
				return output, err
			}
			read := func(path string) []byte {
				b, err := os.ReadFile(filepath.Join(work, path))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			remove := func(path string) {
				if err := os.Remove(filepath.Join(work, path)); err != nil {
					t.Fatal(err)
				}
			}
			preReceipt := filepath.Join(temp, "container-draft-preflight-123-1", "receipt.json")
			receipt := filepath.Join(temp, "container-draft-receipt-123-1", "receipt.json")
			// A conflicting first document followed by an otherwise valid one
			// distinguishes single-document validation from jq's last-result
			// exit semantics. A trailing invalid document could mask that defect.
			appendConflict := func(path string) { write(path, "{}\n"+string(read(path)), 0o600) }
			if strings.HasSuffix(name, "-multidoc") && !strings.HasPrefix(name, "preflight-") {
				appendConflict(strings.TrimSuffix(name, "-multidoc") + ".json")
			}
			if strings.HasPrefix(name, "preflight-") {
				// These are actual pre-effect refusal fixtures. Neither GoReleaser
				// nor any provider mutation exists in this test transport.
				switch name {
				case "preflight-existing-draft": // retain actual synthetic matching draft
				case "preflight-existing-published":
					draft["draft"] = false
					putJSON("list.json", [][]any{{draft}})
				case "preflight-list-multidoc":
					putJSON("list.json", [][]any{{}})
					appendConflict("list.json")
				case "preflight-duplicate-pages":
					putJSON("list.json", [][]any{{map[string]any{"id": 77, "tag_name": "v0.5.0"}}, {map[string]any{"id": 77, "tag_name": "v0.5.0"}}})
				case "preflight-malformed-page":
					putJSON("list.json", []any{[]any{}, map[string]any{"unexpected": true}})
				case "preflight-incomplete-list":
					putJSON("list.json", [][]any{{}})
					write("partial-list", "inert\n", 0600)
				default:
					putJSON("list.json", [][]any{{}})
				}
				if name == "preflight-missing-timeout" {
					remove("bin/timeout")
				}
				if name == "preflight-timeout" {
					remove("bin/timeout")
					write("bin/timeout", "#!/bin/sh\n"+`
set -eu
[ "$#" -eq 8 ] && [ "$1" = --signal=TERM ] && [ "$2" = --kill-after=5s ] && [ "$3" = 30s ] &&
[ "$4" = "$CUSTODY_FIXTURES/bin/gh" ] && [ "$5" = api ] && [ "$6" = --method ] && [ "$7" = GET ] &&
[ "$8" = repos/GoCodeAlone/workflow-plugin-compute-container/git/ref/tags/v0.6.0 ] || exit 42
printf 'timeout simulated\n' > "$CUSTODY_FIXTURES/timeout-call"
exit 124
`, 0700)
				}
				out, err := call("--preflight", event, repo, wfRef, wfSHA, attempt)
				reason := map[string]string{
					"preflight-existing-draft": "preflight-list", "preflight-existing-published": "preflight-list",
					"preflight-list-multidoc": "preflight-list", "preflight-duplicate-pages": "preflight-list", "preflight-malformed-page": "preflight-list", "preflight-incomplete-list": "preflight-list",
					"preflight-missing-timeout": "input", "preflight-timeout": "source",
					"preflight-wrong-main": "source", "preflight-wrong-attempt": "input", "preflight-unsigned-source": "source", "preflight-wrong-workflow-blob": "source", "preflight-moved-tag": "source",
					"preflight-wrong-event": "input", "preflight-wrong-repo": "input", "preflight-wrong-workflow-ref": "input", "preflight-wrong-workflow-sha": "input",
				}[name]
				if err == nil || !strings.Contains(string(out), "DRAFT_CUSTODY_REFUSED:"+reason+"\n") {
					t.Fatalf("wrong preflight refusal: %v %s", err, out)
				}
				for _, path := range []string{preReceipt, receipt} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatal("preflight refusal authorized a write")
					}
				}
				if reason == "input" || name == "preflight-timeout" {
					if _, err := os.Stat(filepath.Join(work, "calls")); !os.IsNotExist(err) {
						t.Fatal("preflight input/timeout invoked GH")
					}
				}
				if name == "preflight-timeout" && string(read("timeout-call")) != "timeout simulated\n" {
					t.Fatal("timeout argv not verified")
				}
				if reason != "input" && name != "preflight-timeout" {
					all := []string{"api --method GET repos/" + custodyRepo + "/git/ref/tags/" + custodyTag, "api --method GET repos/" + custodyRepo + "/git/ref/heads/main", "api --method GET repos/" + custodyRepo + "/git/commits/" + custodyCommit, "api --method GET repos/" + custodyRepo + "/contents/.github/workflows/release.yml?ref=" + custodyCommit, "api --method GET --paginate --slurp repos/" + custodyRepo + "/releases?per_page=100"}
					n := 5
					switch name {
					case "preflight-moved-tag":
						n = 1
					case "preflight-wrong-main":
						n = 2
					case "preflight-unsigned-source":
						n = 3
					case "preflight-wrong-workflow-blob":
						n = 4
					}
					if !reflect.DeepEqual(strings.Split(strings.TrimSuffix(string(read("calls")), "\n"), "\n"), all[:n]) {
						t.Fatal("unexpected preflight transport or retry")
					}
				}
				return
			}
			// First observe absence through the actual helper. Keep post-build
			// fault inputs separately so preflight cannot mask a postdraft RED.
			original := map[string][]byte{}
			for _, path := range []string{"tag.json", "main.json", "commit.json", "workflow.json", "annotated.json", "list.json"} {
				original[path] = read(path)
			}
			goodTagKind, goodTagObject := "commit", custodyCommit
			if strings.HasPrefix(name, "annotated-") {
				goodTagKind, goodTagObject = "tag", annotatedObject
			}
			putJSON("tag.json", map[string]any{"ref": "refs/tags/" + custodyTag, "object": map[string]string{"type": goodTagKind, "sha": goodTagObject}})
			putJSON("main.json", map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": custodyCommit}})
			putJSON("commit.json", map[string]any{"sha": custodyCommit, "tree": map[string]string{"sha": custodyTree}, "verification": map[string]any{"verified": true}})
			putJSON("workflow.json", map[string]any{"type": "file", "path": ".github/workflows/release.yml", "sha": workflowBlob})
			putJSON("annotated.json", map[string]any{"sha": annotatedObject, "tag": custodyTag, "object": map[string]string{"type": "commit", "sha": custodyCommit}})
			putJSON("list.json", [][]any{{map[string]any{"id": 77, "tag_name": "v0.5.0"}}})
			preOut, preErr := call("--preflight", "push", custodyRepo, custodyRepo+"/.github/workflows/release.yml@refs/tags/"+custodyTag, custodyCommit, "1")
			if preErr != nil {
				t.Fatalf("matched absence preflight refused: %v %s", preErr, preOut)
			}
			preBytes, err := os.ReadFile(preReceipt)
			if err != nil {
				t.Fatal(err)
			}
			var pre map[string]any
			if err := json.Unmarshal(preBytes, &pre); err != nil {
				t.Fatal(err)
			}
			wantPre := map[string]any{"schema": "container-draft-preflight.v1", "repository": custodyRepo, "tag": custodyTag, "commit": custodyCommit, "tree": custodyTree, "workflow_blob": workflowBlob, "workflow_ref": custodyRepo + "/.github/workflows/release.yml@refs/tags/" + custodyTag, "tag_kind": goodTagKind, "tag_object": goodTagObject, "run": "123", "attempt": "1", "job": "release", "existing_release_count": float64(0)}
			if !reflect.DeepEqual(pre, wantPre) {
				t.Fatal("preflight source/absence receipt mismatch")
			}
			wantPreCalls := []string{"api --method GET repos/" + custodyRepo + "/git/ref/tags/" + custodyTag}
			if goodTagKind == "tag" {
				wantPreCalls = append(wantPreCalls, "api --method GET repos/"+custodyRepo+"/git/tags/"+annotatedObject)
			}
			wantPreCalls = append(wantPreCalls, "api --method GET repos/"+custodyRepo+"/git/ref/heads/main", "api --method GET repos/"+custodyRepo+"/git/commits/"+custodyCommit, "api --method GET repos/"+custodyRepo+"/contents/.github/workflows/release.yml?ref="+custodyCommit, "api --method GET --paginate --slurp repos/"+custodyRepo+"/releases?per_page=100")
			if !reflect.DeepEqual(strings.Split(strings.TrimSuffix(string(read("calls")), "\n"), "\n"), wantPreCalls) {
				t.Fatal("preflight GET census mismatch")
			}
			remove("calls")
			for path, b := range original {
				write(path, string(b), 0600)
			}
			if name == "missing-gh" {
				remove("bin/gh")
			}
			if name == "nonexec-gh" {
				if err := os.Chmod(filepath.Join(bin, "gh"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "missing-preflight" {
				if err := os.Remove(preReceipt); err != nil {
					t.Fatal(err)
				}
			}
			if name == "changed-preflight" {
				if err := os.WriteFile(preReceipt, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			output, err := call("--postdraft", event, repo, wfRef, wfSHA, attempt)
			calls, readErr := os.ReadFile(filepath.Join(work, "calls"))
			if readErr != nil && !os.IsNotExist(readErr) {
				t.Fatal(readErr)
			}
			allowed := map[string]bool{
				"api --method GET repos/" + custodyRepo + "/git/ref/tags/" + custodyTag:                                  true,
				"api --method GET repos/" + custodyRepo + "/git/tags/" + annotatedObject:                                 true,
				"api --method GET repos/" + custodyRepo + "/git/ref/heads/main":                                          true,
				"api --method GET repos/" + custodyRepo + "/git/commits/" + custodyCommit:                                true,
				"api --method GET repos/" + custodyRepo + "/contents/.github/workflows/release.yml?ref=" + custodyCommit: true,
				"api --method GET --paginate --slurp repos/" + custodyRepo + "/releases?per_page=100":                    true,
				"api --method GET repos/" + custodyRepo + "/releases/42":                                                 true,
			}
			for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
				if line != "" && !allowed[line] {
					t.Fatalf("forbidden operation: %s", line)
				}
			}
			if strings.Contains(string(output), "unexpected gh operation") {
				t.Fatalf("unexpected transport, not custody refusal: %s", output)
			}
			if name != "exact" && name != "annotated-exact" {
				if err == nil {
					t.Fatal("invalid release input accepted")
				}
				reason := map[string]string{
					"wrong-event": "input", "wrong-repo": "input", "wrong-workflow-ref": "input", "wrong-workflow-sha": "input", "wrong-attempt": "input", "missing-gh": "input", "nonexec-gh": "input",
					"moved-tag": "source", "unsigned-source": "source", "wrong-main": "source", "wrong-workflow-blob": "source",
					"bad-checksum": "local-assets", "extra-local": "local-assets", "missing-local": "local-assets",
					"duplicate-draft": "draft-list", "already-published": "draft-list", "prerelease": "draft-list",
					"wrong-asset-digest": "draft-list", "wrong-asset-size": "draft-list", "extra-asset": "draft-list",
					"wrong-asset-state": "draft-list", "duplicate-asset-id": "draft-list",
					"changed-draft-id": "draft-readback", "changed-asset-id": "draft-readback",
					"tag-multidoc": "source", "main-multidoc": "source", "commit-multidoc": "source", "workflow-multidoc": "source", "list-multidoc": "draft-list", "draft-multidoc": "draft-readback",
					"annotated-wrong-object": "source", "annotated-wrong-tag": "source", "annotated-wrong-target": "source", "annotated-nested": "source", "annotated-multidoc": "source", "missing-preflight": "input", "changed-preflight": "source",
				}[name]
				if strings.HasPrefix(name, "annotated-") || strings.HasSuffix(name, "-multidoc") {
					// Assert the exact attempted endpoint. For annotations the
					// already validated matching preflight receipt cannot mask an
					// accidental bypass in the postdraft annotation parser.
					expected := []string{"api --method GET repos/" + custodyRepo + "/git/ref/tags/" + custodyTag}
					if strings.HasPrefix(name, "annotated-") {
						expected = append(expected, "api --method GET repos/"+custodyRepo+"/git/tags/"+annotatedObject)
					} else {
						expected = append(expected,
							"api --method GET repos/"+custodyRepo+"/git/ref/heads/main",
							"api --method GET repos/"+custodyRepo+"/git/commits/"+custodyCommit,
							"api --method GET repos/"+custodyRepo+"/contents/.github/workflows/release.yml?ref="+custodyCommit,
							"api --method GET --paginate --slurp repos/"+custodyRepo+"/releases?per_page=100",
							"api --method GET repos/"+custodyRepo+"/releases/42")
						count := map[string]int{"tag-multidoc": 1, "main-multidoc": 2, "commit-multidoc": 3, "workflow-multidoc": 4, "list-multidoc": 5, "draft-multidoc": 6}[name]
						expected = expected[:count]
					}
					if !reflect.DeepEqual(strings.Split(strings.TrimSuffix(string(calls), "\n"), "\n"), expected) {
						t.Fatal("wrong postdraft refusal endpoint or retry")
					}
				}
				if reason == "input" && len(calls) != 0 {
					t.Fatalf("input refusal made transport calls: %s", calls)
				}
				if !strings.Contains(string(output), "DRAFT_CUSTODY_REFUSED:"+reason+"\n") {
					t.Fatalf("wrong refusal boundary: %s", output)
				}
				if _, err := os.Stat(receipt); !os.IsNotExist(err) {
					t.Fatal("refusal emitted a receipt")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid draft refused: %v: %s", err, output)
			}
			body, err := os.ReadFile(receipt)
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Schema       string         `json:"schema"`
				Repository   string         `json:"repository"`
				Tag          string         `json:"tag"`
				Commit       string         `json:"commit"`
				Tree         string         `json:"tree"`
				WorkflowBlob string         `json:"workflow_blob"`
				WorkflowRef  string         `json:"workflow_ref"`
				TagKind      string         `json:"tag_kind"`
				TagObject    string         `json:"tag_object"`
				Run          string         `json:"run"`
				Attempt      string         `json:"attempt"`
				DraftID      int            `json:"draft_id"`
				Assets       []custodyAsset `json:"assets"`
			}
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if got.Schema != "container-draft-custody.v1" || got.Repository != custodyRepo || got.Tag != custodyTag ||
				got.Commit != custodyCommit || got.Tree != custodyTree || got.WorkflowBlob != workflowBlob ||
				got.WorkflowRef != wfRef || got.TagKind != goodTagKind || got.TagObject != goodTagObject || got.Run != "123" || got.Attempt != "1" || got.DraftID != 42 || len(got.Assets) != len(assets) {
				t.Fatal("receipt source or draft identity mismatch")
			}
			for i, asset := range got.Assets {
				if asset != assets[i] {
					t.Fatalf("asset %d differs", i)
				}
			}
			wantCalls := []string{
				"api --method GET repos/" + custodyRepo + "/git/ref/tags/" + custodyTag,
				"api --method GET repos/" + custodyRepo + "/git/ref/heads/main",
				"api --method GET repos/" + custodyRepo + "/git/commits/" + custodyCommit,
				"api --method GET repos/" + custodyRepo + "/contents/.github/workflows/release.yml?ref=" + custodyCommit,
				"api --method GET --paginate --slurp repos/" + custodyRepo + "/releases?per_page=100",
				"api --method GET repos/" + custodyRepo + "/releases/42",
			}
			if name == "annotated-exact" {
				wantCalls = append(wantCalls[:1], append([]string{"api --method GET repos/" + custodyRepo + "/git/tags/" + annotatedObject}, wantCalls[1:]...)...)
			}
			gotCalls := strings.Split(strings.TrimSuffix(string(calls), "\n"), "\n")
			if !reflect.DeepEqual(gotCalls, wantCalls) {
				t.Fatalf("exact ordered positive GET census mismatch: got %q want %q", gotCalls, wantCalls)
			}
		})
	}
}

// The current released capability block is the only executable native gate
// allowed here (optionally using the already pinned absolute wfctl path).
const draftNativeGate = `set -euo pipefail
test "$(uname -s)" = Linux
RUNNER_ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
case "$RUNNER_ARCH" in amd64|arm64) ;; *) exit 1 ;; esac
BIN=$(jq -er --arg arch "$RUNNER_ARCH" '
  [.[] | select(.type=="Binary" and .goos=="linux" and .goarch==$arch
    and .name=="workflow-plugin-compute-container" and .extra.ID=="workflow-plugin-compute-container")]
  | if length != 1 then error("expected exactly one native plugin")
    else .[0].path
      | if type=="string" and length>0 then .
        else error("missing native plugin path") end
    end
' dist/artifacts.json)
test -f "$BIN"
test -r "$BIN"
test -x "$BIN"
test -f plugin.json
jq -e --arg version "${GITHUB_REF_NAME#v}" '.name == "workflow-plugin-compute-container" and .version == $version' plugin.json >/dev/null
wfctl plugin verify-capabilities --binary "$BIN" .`

func validateDraftOnlyWorkflow(data []byte) error {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var workflow map[string]any
	if err := dec.Decode(&workflow); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("expected exactly one YAML document")
	}
	// Scalar inputs are accepted independent of YAML bool/int quoting, not
	// arbitrary maps, lists, or shell expressions.
	scalar := func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case bool, int:
			return fmt.Sprint(x)
		default:
			return ""
		}
	}
	keys := func(raw any, names ...string) (map[string]any, bool) {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, false
		}
		for k := range m {
			if !containsString(names, k) {
				return nil, false
			}
		}
		return m, true
	}
	exact := func(raw any, want map[string]string) bool {
		m, ok := raw.(map[string]any)
		if !ok || len(m) != len(want) {
			return false
		}
		for k, v := range want {
			if x, exists := m[k]; !exists || scalar(x) != v {
				return false
			}
		}
		return true
	}
	if _, ok := keys(workflow, "name", "on", "permissions", "concurrency", "jobs"); !ok ||
		!exact(workflow["permissions"], map[string]string{"contents": "write"}) {
		return fmt.Errorf("unexpected workflow keys or permissions")
	}
	on, ok := keys(workflow["on"], "push")
	if !ok || len(on) != 1 {
		return fmt.Errorf("only tag push is admitted")
	}
	push, ok := keys(on["push"], "tags")
	if !ok || !reflect.DeepEqual(push["tags"], []any{"v*"}) {
		return fmt.Errorf("unexpected release trigger")
	}
	concurrency, ok := keys(workflow["concurrency"], "group", "cancel-in-progress")
	if !ok || scalar(concurrency["cancel-in-progress"]) != "false" ||
		!regexp.MustCompile(`^[A-Za-z0-9_-]*\$\{\{ github\.ref(_name)? \}\}$`).MatchString(scalar(concurrency["group"])) {
		return fmt.Errorf("expected serialized tag-bound release")
	}
	jobs, ok := keys(workflow["jobs"], "release")
	if !ok || len(jobs) != 1 {
		return fmt.Errorf("unexpected release job")
	}
	job, ok := keys(jobs["release"], "name", "runs-on", "steps")
	if !ok || scalar(job["runs-on"]) != "ubuntu-latest" {
		return fmt.Errorf("unexpected release execution")
	}
	steps, ok := job["steps"].([]any)
	if !ok || len(steps) != 9 {
		return fmt.Errorf("expected exactly nine active release steps")
	}
	ids := map[string]bool{}
	// No conditional skip/continue-on-error, reusable workflow, extra steps
	// or shell wrappers. Display names and step IDs are not authority.
	for i, raw := range steps {
		step, ok := keys(raw, "name", "id", "if", "uses", "run", "with", "env")
		if !ok {
			return fmt.Errorf("step %d unexpected keys", i)
		}
		if cond, present := step["if"]; present && scalar(cond) != "success()" && scalar(cond) != "${{ success() }}" {
			return fmt.Errorf("step %d unexpected conditional", i)
		}
		if id, present := step["id"]; present {
			id := scalar(id)
			if id == "" || ids[id] {
				return fmt.Errorf("step %d invalid ID", i)
			}
			ids[id] = true
		}
		has := func(k string) bool { _, exists := step[k]; return exists }
		action := func(use string, inputs map[string]string) bool {
			return scalar(step["uses"]) == use && !has("run") && exact(step["with"], inputs)
		}
		command := func(run string) bool {
			return !has("uses") && !has("with") && strings.TrimSuffix(scalar(step["run"]), "\n") == run
		}
		tokenEnv := func(key string) bool {
			return exact(step["env"], map[string]string{key: "${{ github.token }}"}) ||
				exact(step["env"], map[string]string{key: "${{ secrets.GITHUB_TOKEN }}"})
		}
		valid := false
		switch i {
		case 0:
			valid = !has("env") && action("actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10",
				map[string]string{"fetch-depth": "0", "persist-credentials": "false"})
		case 1:
			valid = !has("env") && action("actions/setup-go@4a3601121dd01d1626a1e23e37211e3254c1c06c",
				map[string]string{"go-version": "1.27.5", "cache": "false"})
		case 2:
			valid = !has("env") && action("GoCodeAlone/setup-wfctl@2e0915cc52dc050bd004dd2116ee151f5c243de7",
				map[string]string{"version": "v0.96.1", "install-dir": "${{ runner.temp }}/wfctl-bin",
					"expected-sha256": "dc7731cde3aeceea91fcf3fb825ee13a31e3a518ae5d3f00d8ab956ee67db1a1", "use-cache": "false", "skip-update": "true"})
		case 3:
			run := `wfctl plugin validate-contract --for-publish --tag "${{ github.ref_name }}" .`
			valid = !has("env") && (command(run) || command(strings.Replace(run, "wfctl ", `"${{ runner.temp }}/wfctl-bin/wfctl" `, 1)))
		case 4:
			valid = (tokenEnv("GH_TOKEN") || tokenEnv("GITHUB_TOKEN")) && command("bash .github/scripts/qualify-release-draft.sh --preflight")
		case 5:
			valid = tokenEnv("GITHUB_TOKEN") && action("goreleaser/goreleaser-action@5daf1e915a5f0af01ddbcd89a43b8061ff4f1a89",
				map[string]string{"distribution": "goreleaser", "version": "2.20.7", "args": "release --clean"})
		case 6:
			valid = !has("env") && (command(draftNativeGate) || command(strings.Replace(draftNativeGate, "wfctl plugin verify-capabilities", `"${{ runner.temp }}/wfctl-bin/wfctl" plugin verify-capabilities`, 1)))
		case 7:
			// The helper determines source custody itself; the credential is
			// the normal job token, not an arbitrary caller-supplied override.
			valid = (tokenEnv("GH_TOKEN") || tokenEnv("GITHUB_TOKEN")) && command("bash .github/scripts/qualify-release-draft.sh --postdraft")
		case 8:
			inputs, ok := keys(step["with"], "name", "path", "if-no-files-found", "retention-days")
			name := scalar(inputs["name"])
			valid = ok && !has("env") && !has("run") && scalar(step["uses"]) == "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" &&
				len(name) > 0 && len(name) <= 128 && !strings.ContainsAny(name, "\r\n") &&
				scalar(inputs["path"]) == "${{ runner.temp }}/container-draft-receipt-${{ github.run_id }}-${{ github.run_attempt }}/receipt.json" &&
				scalar(inputs["if-no-files-found"]) == "error"
			if retained, exists := inputs["retention-days"]; exists {
				valid = valid && regexp.MustCompile(`^([1-9]|[1-8][0-9]|90)$`).MatchString(scalar(retained))
			}
		}
		if !valid {
			return fmt.Errorf("step %d not in exact draft-only action/command scope", i)
		}
	}
	return nil
}

func containsString(values []string, s string) bool {
	for _, v := range values {
		if v == s {
			return true
		}
	}
	return false
}

func TestReleaseDraftOnlyWiring(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDraftOnlyWorkflow(data); err != nil {
		t.Fatal(err)
	}
	// GoReleaser's actual repository configuration must also create drafts.
	config, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Release struct {
			Draft bool `yaml:"draft"`
		} `yaml:"release"`
	}
	if err := yaml.Unmarshal(config, &doc); err != nil || !doc.Release.Draft {
		t.Fatalf("GoReleaser must remain draft-only: %v", err)
	}
}

// The fixture proves active YAML interpretation and a closed step sequence;
// it does not establish that the production helper or workflow exists yet.
const draftWiringFixture = `name: Release
on:
  push:
    tags:
      - 'v*'
permissions:
  contents: write
concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-go@4a3601121dd01d1626a1e23e37211e3254c1c06c
        with:
          go-version: '1.27.5'
          cache: false
      - uses: GoCodeAlone/setup-wfctl@2e0915cc52dc050bd004dd2116ee151f5c243de7 # v1.3.0
        with:
          version: v0.96.1
          install-dir: ${{ runner.temp }}/wfctl-bin
          expected-sha256: dc7731cde3aeceea91fcf3fb825ee13a31e3a518ae5d3f00d8ab956ee67db1a1 # Linux amd64
          use-cache: 'false'
          skip-update: true
      - name: Validate plugin contract for publish
        run: wfctl plugin validate-contract --for-publish --tag "${{ github.ref_name }}" .
      - name: Verify release absence before draft build
        env:
          GH_TOKEN: ${{ github.token }}
        run: bash .github/scripts/qualify-release-draft.sh --preflight
      - uses: goreleaser/goreleaser-action@5daf1e915a5f0af01ddbcd89a43b8061ff4f1a89
        with:
          distribution: goreleaser
          version: '2.20.7'
          args: release --clean
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - name: Verify capabilities
        run: |
          set -euo pipefail
          test "$(uname -s)" = Linux
          RUNNER_ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
          case "$RUNNER_ARCH" in amd64|arm64) ;; *) exit 1 ;; esac
          BIN=$(jq -er --arg arch "$RUNNER_ARCH" '
            [.[] | select(.type=="Binary" and .goos=="linux" and .goarch==$arch
              and .name=="workflow-plugin-compute-container" and .extra.ID=="workflow-plugin-compute-container")]
            | if length != 1 then error("expected exactly one native plugin")
              else .[0].path
                | if type=="string" and length>0 then .
                  else error("missing native plugin path") end
              end
          ' dist/artifacts.json)
          test -f "$BIN"
          test -r "$BIN"
          test -x "$BIN"
          test -f plugin.json
          jq -e --arg version "${GITHUB_REF_NAME#v}" '.name == "workflow-plugin-compute-container" and .version == $version' plugin.json >/dev/null
          wfctl plugin verify-capabilities --binary "$BIN" .
      - name: Check draft custody
        env:
          GH_TOKEN: ${{ github.token }}
        run: bash .github/scripts/qualify-release-draft.sh --postdraft
      - name: Persist draft custody receipt
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f
        with:
          name: container-draft-receipt
          path: ${{ runner.temp }}/container-draft-receipt-${{ github.run_id }}-${{ github.run_attempt }}/receipt.json
          if-no-files-found: error
`

func TestReleaseDraftOnlyWiringValidator(t *testing.T) {
	for _, tc := range []struct {
		name, old, new string
	}{
		{"commented-helper", "        run: bash .github/scripts/qualify-release-draft.sh --postdraft", "        # run: bash .github/scripts/qualify-release-draft.sh --postdraft"},
		{"dead-custody", "      - name: Check draft custody", "      - name: Check draft custody\n        if: false"},
		{"dead-preflight", "      - name: Verify release absence before draft build", "      - name: Verify release absence before draft build\n        if: false"},
		{"wrong-preflight-mode", "        run: bash .github/scripts/qualify-release-draft.sh --preflight", "        run: bash .github/scripts/qualify-release-draft.sh --postdraft"},
		{"continue-on-error", "      - name: Verify capabilities", "      - name: Verify capabilities\n        continue-on-error: true"},
		{"alternate-action", "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f", "actions/github-script@v7"},
		{"alternate-command", "        run: bash .github/scripts/qualify-release-draft.sh --postdraft", "        run: gh api --method PATCH repos/owner/repo/releases/42"},
		{"wrong-build-command", "          args: release --clean", "          args: release --clean --draft=false"},
		{"wrong-receipt-path", "/receipt.json", "/other.json"},
		{"silent-missing-receipt", "          if-no-files-found: error", "          if-no-files-found: ignore"},
		{"extra-step", "          if-no-files-found: error\n", "          if-no-files-found: error\n      - run: gh release edit v0.6.0 --draft=false\n"},
		{"extra-job", "jobs:\n", "jobs:\n  alternate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release edit v0.6.0 --draft=false\n"},
		{"second-document", "          if-no-files-found: error\n", "          if-no-files-found: error\n---\njobs: {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(draftWiringFixture, tc.old) != 1 {
				t.Fatalf("fixture mutation not exact: %q", tc.old)
			}
			if err := validateDraftOnlyWorkflow([]byte(strings.Replace(draftWiringFixture, tc.old, tc.new, 1))); err == nil {
				t.Fatal("unsafe active workflow accepted")
			}
		})
	}
	t.Run("exact-active-draft-only", func(t *testing.T) {
		if err := validateDraftOnlyWorkflow([]byte(draftWiringFixture)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("custody-before-native", func(t *testing.T) {
		var wf map[string]any
		if err := yaml.Unmarshal([]byte(draftWiringFixture), &wf); err != nil {
			t.Fatal(err)
		}
		steps := wf["jobs"].(map[string]any)["release"].(map[string]any)["steps"].([]any)
		steps[6], steps[7] = steps[7], steps[6]
		data, err := yaml.Marshal(wf)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateDraftOnlyWorkflow(data); err == nil {
			t.Fatal("custody before native gate accepted")
		}
	})
	t.Run("build-before-preflight", func(t *testing.T) {
		var wf map[string]any
		if err := yaml.Unmarshal([]byte(draftWiringFixture), &wf); err != nil {
			t.Fatal(err)
		}
		steps := wf["jobs"].(map[string]any)["release"].(map[string]any)["steps"].([]any)
		steps[4], steps[5] = steps[5], steps[4]
		data, err := yaml.Marshal(wf)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateDraftOnlyWorkflow(data); err == nil {
			t.Fatal("provider write before absence preflight accepted")
		}
	})
}
