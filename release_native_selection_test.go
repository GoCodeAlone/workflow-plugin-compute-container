//go:build linux || darwin

package computecontainer_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseNativeArtifactSelection(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "      - name: Verify capabilities\n        run: |\n"
	if strings.Count(string(data), marker) != 1 {
		t.Fatal("expected one actual capability-check shell block")
	}
	_, after, _ := strings.Cut(string(data), marker)
	var body []string
	for _, line := range strings.Split(after, "\n") {
		if !strings.HasPrefix(line, "          ") {
			break
		}
		body = append(body, strings.TrimPrefix(line, "          "))
	}
	run := strings.Join(body, "\n")
	if run == "" || strings.Contains(run, "${{") {
		t.Fatal("missing or unsupported capability shell block")
	}
	findTool := func(name string) string {
		t.Helper()
		p, err := exec.LookPath(name)
		if err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("required release fixture tool %s: %v", name, err)
			}
			t.Skipf("release fixture requires %s", name)
		}
		return p
	}
	bash, jq := findTool("bash"), findTool("jq")
	for _, name := range []string{"normal", "arm64", "zero", "duplicate", "missing-path", "missing-file", "nonexecutable", "wrong-plugin", "wrong-platform", "wrong-build", "missing-manifest", "wrong-manifest", "sentinel-manifest", "verifier-failure"} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			for _, dir := range []string{"bin", "dist"} {
				if err := os.Mkdir(filepath.Join(work, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(p, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(work, p), []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			machine, arch := "x86_64", "amd64"
			if name == "arm64" {
				machine, arch = "aarch64", "arm64"
			}
			write("bin/uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo "+machine+";; *) exit 1;; esac\n", 0o700)
			verifier := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$TEST_RECEIPT\"\n"
			if name == "verifier-failure" {
				verifier += "exit 42\n"
			}
			write("bin/wfctl", verifier, 0o700)
			mode := os.FileMode(0o700)
			if name == "nonexecutable" {
				mode = 0o600
			}
			if name != "missing-file" {
				write("dist/plugin", "inert artifact\n", mode)
			}
			record := map[string]any{"type": "Binary", "goos": "linux", "goarch": arch, "name": "workflow-plugin-compute-container", "path": "dist/plugin", "extra": map[string]string{"ID": "workflow-plugin-compute-container"}}
			switch name {
			case "missing-path":
				delete(record, "path")
			case "wrong-plugin":
				record["name"] = "workflow-plugin-compute-container-helper"
			case "wrong-platform":
				record["goos"] = "darwin"
			case "wrong-build":
				record["extra"] = map[string]string{"ID": "other-build"}
			}
			records := []map[string]any{record}
			if name == "zero" {
				records = []map[string]any{}
			} else if name == "duplicate" {
				records = append(records, record)
			}
			encoded, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			write("dist/artifacts.json", string(encoded), 0o600)
			version := "0.5.9"
			if name == "wrong-manifest" {
				version = "0.5.8"
			} else if name == "sentinel-manifest" {
				version = "0.0.0"
			}
			if name != "missing-manifest" {
				write("plugin.json", `{"name":"workflow-plugin-compute-container","version":"`+version+`"}`, 0o600)
			}
			receipt := filepath.Join(work, "receipt")
			cmd := exec.Command(bash, "-c", run)
			cmd.Dir = work
			cmd.Env = []string{"PATH=" + filepath.Join(work, "bin") + ":" + filepath.Dir(jq) + ":/usr/bin:/bin", "RUNNER_TEMP=" + work, "GITHUB_REF_NAME=v0.5.9", "TEST_RECEIPT=" + receipt}
			output, runErr := cmd.CombinedOutput()
			got, receiptErr := os.ReadFile(receipt)
			switch name {
			case "normal", "arm64":
				if runErr != nil || receiptErr != nil || string(got) != "plugin verify-capabilities --binary dist/plugin .\n" {
					t.Fatalf("valid artifact invocation failed: err=%v receiptErr=%v got=%q output=%s", runErr, receiptErr, got, output)
				}
			case "verifier-failure":
				if runErr == nil || receiptErr != nil {
					t.Fatalf("verifier error not propagated: err=%v receiptErr=%v output=%s", runErr, receiptErr, output)
				}
			default:
				if runErr == nil || !os.IsNotExist(receiptErr) {
					t.Fatalf("invalid artifact reached verifier: err=%v receiptErr=%v output=%s", runErr, receiptErr, output)
				}
			}
		})
	}
}
