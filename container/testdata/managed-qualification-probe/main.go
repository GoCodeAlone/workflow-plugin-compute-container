// A synthetic, static, offline probe for the disposable managed-runtime VM.
// The scope observation comes from the host's live scoped containerd query;
// a caller-supplied scope string alone is never evidence.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const workspace = "/workspace"

type receipt struct {
	Nonce  string `json:"nonce"`
	Scope  string `json:"scope"`
	TaskID string `json:"task_id"`
}

type evidence struct {
	Workspace bool     `json:"workspace"`
	Network   bool     `json:"network"`
	Env       bool     `json:"env"`
	Proof     bool     `json:"proof"`
	Cleanup   bool     `json:"cleanup"`
	Digest    string   `json:"digest"`
	Details   []string `json:"details"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 || !strings.HasPrefix(os.Args[1], "wfcompute-") || os.Getenv("WFCOMPUTE_RUNTIME_PROBE") != "1" {
		return errors.New("probe inputs invalid")
	}
	scope := os.Args[1]
	if cwd, err := os.Getwd(); err != nil || cwd != workspace {
		return errors.New("workspace mount/cwd invalid")
	}
	// Rootfs must actually be read-only, not merely inaccessible due to DAC.
	rootProbe := "/wfcompute-managed-qualification-write"
	f, err := os.OpenFile(rootProbe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_ = f.Close()
		_ = os.Remove(rootProbe)
		return errors.New("root filesystem was writable")
	}
	if !errors.Is(err, syscall.EROFS) {
		return errors.New("root filesystem read-only not verified")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	attrs := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			attrs[k] = strings.TrimSpace(v)
		}
	}
	if attrs["NoNewPrivs"] != "1" || attrs["CapEff"] != "0000000000000000" {
		return errors.New("security flags not enforced")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		return errors.New("network interface observation unavailable")
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			return errors.New("non-loopback network interface present")
		}
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	nonce := hex.EncodeToString(nonceBytes)
	payload := []byte("synthetic-managed-probe:" + nonce)
	testPath := filepath.Join(workspace, "payload")
	if err := os.WriteFile(testPath, payload, 0o600); err != nil {
		return err
	}
	got, err := os.ReadFile(testPath)
	if err != nil || string(got) != string(payload) {
		return errors.New("workspace readback mismatch")
	}
	if err := os.Remove(testPath); err != nil {
		return err
	}
	ready := filepath.Join(workspace, "ready")
	ack := filepath.Join(workspace, "scope-receipt")
	tempReady := filepath.Join(workspace, "ready.tmp")
	readyFile, err := os.OpenFile(tempReady, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = readyFile.Write([]byte(nonce))
	if err = errors.Join(err, readyFile.Close()); err != nil {
		return err
	}
	if err := os.Rename(tempReady, ready); err != nil {
		return err
	}
	var observed receipt
	deadline := time.Now().Add(12 * time.Second)
	for {
		data, err := os.ReadFile(ack)
		if err == nil {
			if json.Unmarshal(data, &observed) != nil || observed.Nonce != nonce || observed.Scope != scope || observed.TaskID == "" {
				return errors.New("scoped live-task receipt mismatch")
			}
			break
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			return errors.New("scoped live-task evidence unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, path := range []string{ready, ack} {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(workspace)
	if err != nil || len(entries) != 0 {
		return errors.New("owned workspace residue")
	}
	digest := sha256.Sum256(append(payload, []byte("\x00"+observed.Scope+"\x00"+observed.TaskID)...))
	return json.NewEncoder(os.Stdout).Encode(evidence{Workspace: true, Network: true, Env: true, Proof: true, Cleanup: true, Digest: "sha256:" + hex.EncodeToString(digest[:]), Details: []string{"runtime-scope:" + scope, "root-readonly-observed", "no-new-privileges-observed", "capabilities-zero-observed", "loopback-only-observed"}})
}
