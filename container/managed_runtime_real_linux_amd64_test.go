//go:build linux && amd64

package container

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
	"golang.org/x/sys/unix"
)

// This qualification deliberately does not use the ordinary backend smoke test:
// that test may pass with unsupported reports or the host's system nerdctl.
// Run only inside a disposable Linux/amd64 VM, as root, with an independently
// reviewed offline OCI probe archive and exact image config digest.
func TestManagedContainerdRuntimeRealQualification(t *testing.T) {
	if os.Getenv("WFCOMPUTE_MANAGED_RUNTIME_REAL") != "1" {
		t.Skip("explicit managed-runtime qualification required")
	}
	if os.Geteuid() != 0 || os.Getenv("WFCOMPUTE_QUALIFICATION_DISPOSABLE") != "1" {
		t.Fatal("managed runtime qualification requires root on a disposable Linux amd64 VM")
	}
	archive := os.Getenv("WFCOMPUTE_MANAGED_RUNTIME_PROBE_ARCHIVE")
	archiveDigest := os.Getenv("WFCOMPUTE_MANAGED_RUNTIME_PROBE_ARCHIVE_SHA256")
	image := os.Getenv("WFCOMPUTE_MANAGED_RUNTIME_PROBE_IMAGE_ID")
	if archive == "" || !filepath.IsAbs(archive) || !qualificationDigest(archiveDigest) || !qualificationDigest(image) {
		t.Fatal("absolute reviewed probe archive, sha256:<archive hash>, and sha256:<image config ID> required")
	}

	data, err := os.ReadFile("../managed-runtime-bundles.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog ManagedRuntimeBundleCatalog
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	const bundleID = "managed-containerd-linux-amd64"
	now := time.Now().UTC()
	bundle, err := catalog.BundleForTarget(bundleID, "linux", "amd64", now)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Version != "v2.4.4" || bundle.ArtifactDigest != "sha256:736d77feb4f615641dfcc0f4d2a3c6a7aa015012e392a0771f18d1e68cf63772" ||
		bundle.SignatureKeyID != "49524C6F9F638F1A" || bundle.CVEPolicy.PolicyDigest != "sha256:fef116e3e150b5dfbc6bcb5563b94c354a7aaa2f7290483caf03d9ecad899f14" {
		t.Fatal("qualification is bound to the reviewed v2.4.4 descriptor")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	// A short path is required for the UNIX-domain socket. Everything created
	// by this test, including daemon root/state and client cache, stays here.
	root, err := os.MkdirTemp("/tmp", "wfcmq-")
	if err != nil {
		t.Fatal(err)
	}
	cleanupKnown := true // before daemon launch, only our inert files exist
	t.Cleanup(func() {
		if !cleanupKnown {
			t.Error("cleanup_unknown: retained owned runtime root for disposable VM teardown")
			return
		}
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	// Hash the exact bytes copied into our private directory; the external
	// input path is never passed to a subsequently executing runtime.
	input, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	ownedArchive := filepath.Join(root, "probe.oci.tar")
	output, err := os.OpenFile(ownedArchive, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	const maxProbeArchive = 512 << 20
	digest := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(digest, output), io.LimitReader(input, maxProbeArchive+1))
	if err := errors.Join(copyErr, input.Close(), output.Close()); err != nil {
		t.Fatal(err)
	}
	if n > maxProbeArchive || "sha256:"+hex.EncodeToString(digest.Sum(nil)) != archiveDigest {
		t.Fatal("probe archive exceeds bound or digest does not match")
	}
	indexInput, err := os.Open(ownedArchive)
	if err != nil {
		t.Fatal(err)
	}
	indexRef, err := qualificationArchiveIndexRef(indexInput)
	if err := errors.Join(err, indexInput.Close()); err != nil {
		t.Fatal(err)
	}
	installRoot := filepath.Join(root, "install")
	if err := os.MkdirAll(installRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(installRoot, "qual-sibling")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	installer := ManagedRuntimeBundleInstaller{Catalog: catalog, InstallRoot: installRoot}
	req := ManagedRuntimeInstallRequest{BundleID: bundleID, TargetOS: "linux", TargetArch: "amd64"}
	doctorReq := ManagedRuntimeDoctorRequest{BundleID: bundleID, TargetOS: "linux", TargetArch: "amd64"}
	installed, err := installer.Install(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if installed.BundleID != bundleID || installed.Version != bundle.Version ||
		installed.Root != filepath.Join(installRoot, bundleID) ||
		installed.CommandPath != filepath.Join(installRoot, bundleID, "bin", "nerdctl") ||
		installed.ArtifactDigest != bundle.ArtifactDigest || installed.ChecksumDigest != bundle.ChecksumDigest ||
		installed.SignatureDigest != bundle.SignatureDigest || installed.TrustRootDigest != bundle.TrustRootDigest ||
		!installed.ScopedStoreEnforced || !installed.HostGlobalStoreExcluded || len(installed.FileDigests) == 0 {
		t.Fatal("install result differs from reviewed descriptor or scoped custody")
	}
	doctor, err := installer.Doctor(ctx, doctorReq)
	if err != nil || doctor.Status != ManagedRuntimeLifecycleStatusOK ||
		doctor.CommandPath != installed.CommandPath || doctor.ArtifactDigest != bundle.ArtifactDigest ||
		doctor.SignatureDigest != bundle.SignatureDigest {
		t.Fatalf("initial doctor failed: status=%s err=%v", doctor.Status, err)
	}
	reinstalled, err := installer.Reinstall(ctx, req)
	if err != nil || !reinstalled.Uninstall.Removed || !reinstalled.Uninstall.ScopedOnly ||
		reinstalled.Doctor.Status != ManagedRuntimeLifecycleStatusOK ||
		!reflect.DeepEqual(reinstalled.Install.FileDigests, installed.FileDigests) {
		t.Fatalf("reinstall did not preserve exact payload: doctor=%s err=%v", reinstalled.Doctor.Status, err)
	}

	bin := filepath.Join(installed.Root, "bin")
	for _, path := range []string{filepath.Join(bin, "containerd"), filepath.Join(bin, "ctr"), filepath.Join(bin, "runc"), filepath.Join(bin, "containerd-shim-runc-v2"), installed.CommandPath} {
		if err := managedRuntimeRequireFileUnderRoot(installed.Root, path); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"daemon-root", "daemon-state", "nerdctl-data", "home", "xdg-config", "xdg-run", "cni-config", "probe-workspace"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	nerdctlConfig := filepath.Join(root, "nerdctl.toml")
	if err := os.WriteFile(nerdctlConfig, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"NERDCTL_TOML=" + nerdctlConfig, "PATH=" + bin + ":/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + filepath.Join(root, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(root, "xdg-config"), "XDG_RUNTIME_DIR=" + filepath.Join(root, "xdg-run"),
		"LANG=C", "LC_ALL=C"}
	config := filepath.Join(root, "containerd.toml")
	if err := os.WriteFile(config, []byte("version = 3\ndisabled_plugins = [\"io.containerd.grpc.v1.cri\", \"io.containerd.cri.v1.images\", \"io.containerd.cri.v1.runtime\", \"io.containerd.nri.v1.nri\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "daemon.sock")
	daemon := exec.Command(filepath.Join(bin, "containerd"), "--config", config,
		"--root", filepath.Join(root, "daemon-root"), "--state", filepath.Join(root, "daemon-state"), "--address", socket)
	daemon.Env = env
	log, err := os.Create(filepath.Join(root, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	daemon.Stdout, daemon.Stderr = log, log
	if err := daemon.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	cleanupKnown = false
	exited := make(chan error, 1)
	go func() { exited <- daemon.Wait() }()
	stopped, stopAttempted := false, false
	var stopErr error
	stop := func() error {
		if stopAttempted {
			return stopErr
		}
		stopAttempted = true
		stopped, stopErr = qualificationShutdown(exited, func() error { return daemon.Process.Signal(syscall.SIGTERM) }, daemon.Process.Kill, 15*time.Second, 5*time.Second)
		if stopped {
			stopErr = errors.Join(stopErr, log.Close())
		}
		return stopErr
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("owned daemon cleanup: %v", err)
		}
	})
	ctr := filepath.Join(bin, "ctr")
	healthCtx, healthCancel := context.WithTimeout(ctx, 30*time.Second)
	defer healthCancel()
	for {
		if info, statErr := os.Lstat(socket); statErr == nil && info.Mode()&os.ModeSocket != 0 {
			if _, healthErr := qualificationCommand(healthCtx, env, ctr, "--address", socket, "version"); healthErr == nil {
				break
			}
		}
		select {
		case err := <-exited:
			stopped, stopAttempted = true, true
			stopErr = errors.Join(err, log.Close(), errors.New("owned daemon exited before qualification"))
			t.Fatalf("owned containerd exited during startup: %v", stopErr)
		case <-healthCtx.Done():
			t.Fatal("owned containerd did not become healthy")
		case <-time.After(200 * time.Millisecond):
		}
	}

	scope := ManagedRuntimeScopeName(bundleID, bundle.ConformanceProfile)
	workspace := filepath.Join(root, "probe-workspace")
	workspaceFD, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(workspaceFD) })
	handles := &qualificationProcessHandles{}
	t.Cleanup(handles.close)
	runner := qualificationRuntimeRunner{command: installed.CommandPath, socket: socket, dataRoot: filepath.Join(root, "nerdctl-data"),
		cniConfig: filepath.Join(root, "cni-config"), cniPath: filepath.Join(installed.Root, "libexec", "cni"), env: env,
		ctr: ctr, scope: scope, workspace: workspace, workspaceFD: workspaceFD, handles: handles}
	probes := ManagedContainerdRuntimeProbes(catalog, installRoot, runner, now)
	if len(probes) != 1 || probes[0].Options.Command != installed.CommandPath ||
		!reflect.DeepEqual(probes[0].Options.ManagedBundle, &bundle) {
		t.Fatal("managed probe did not select the exact installed runtime and descriptor")
	}
	probe := probes[0]
	// Rootful qualification must never claim the default user-namespace
	// classification. This override is test-only, not a runtime policy change.
	probe.Options.IsolationMode = core.RuntimeIsolationSharedKernelContainer
	// This fixture exercises sandboxed execution, not image-build behavior.
	probe.Options.RuntimeProfiles = []core.RuntimeProfile{core.RuntimeProfileSandboxedOCI}
	const probeImageRef = "localhost/wfcompute-managed-probe:qualification"
	probe.Options.ConformanceImage = probeImageRef
	probe.Options.ConformanceCommand = []string{defaultConformanceCommand, scope}
	probe.Options.ConformanceWorkspace = workspace
	if !reflect.DeepEqual(probe.Options.RuntimeScopeArgs, []string{"--namespace", scope}) {
		t.Fatal("managed namespace differs from expected policy")
	}
	run := func(args ...string) []byte {
		t.Helper()
		res, err := runner.Run(ctx, installed.CommandPath, append([]string{"--namespace", scope}, args...)...)
		if err != nil {
			t.Fatalf("managed runtime command %s: %v", args[0], err)
		}
		return res.Stdout
	}
	actual := strings.TrimSpace(string(run("version", "--format", "{{.Client.Version}}")))
	if strings.TrimPrefix(actual, "v") != strings.TrimPrefix(bundle.Version, "v") {
		t.Fatalf("actual installed nerdctl version %q does not match descriptor", actual)
	}
	scopedCtr := func(args ...string) (RuntimeCommandResult, error) {
		return qualificationCommand(ctx, env, ctr, append([]string{"--address", socket, "--namespace", scope}, args...)...)
	}
	if err := qualificationExpectImageRefs(scopedCtr); err != nil {
		t.Fatal("cleanup_unknown: before import: ", err)
	}
	run("load", "-i", ownedArchive)
	if err := qualificationExpectImageRefs(scopedCtr, probeImageRef, indexRef); err != nil {
		t.Fatal("cleanup_unknown: after import: ", err)
	}
	inspect := run("image", "inspect", probeImageRef)
	var images []struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(inspect, &images); err != nil || len(images) != 1 || images[0].ID != image {
		t.Fatal("loaded image config ID did not match reviewed image")
	}
	report := probe.Probe(ctx)
	if err := report.Validate(); err != nil || report.Status != core.RuntimeBackendSupported ||
		report.Version != bundle.Version || report.BackendID != bundleID || report.IsolationMode != core.RuntimeIsolationSharedKernelContainer || !reflect.DeepEqual(report.Bundle, &bundle) ||
		len(report.ExecutorProviders) != 1 || report.ExecutorProviders[0] != SandboxedCommandProviderName {
		t.Fatalf("managed runtime qualification failed: status=%s reason=%s err=%v", report.Status, report.Reason, err)
	}
	if !report.Evidence.Workspace || !report.Evidence.Network || !report.Evidence.Env ||
		!report.Evidence.Proof || !report.Evidence.Cleanup {
		t.Fatal("runtime evidence incomplete")
	}
	if entries, err := os.ReadDir(workspace); err != nil || len(entries) != 0 {
		t.Fatal("managed probe workspace residue")
	}
	if got := strings.TrimSpace(string(run("ps", "-aq"))); got != "" {
		t.Fatal("probe left a container in the owned namespace")
	}
	// nerdctl v2.4.4's OCI import also stores the top-level index as
	// import@<index digest>. Removing its tagged manifest does not remove
	// that separate reference. Delete only those two verified own refs,
	// never an arbitrary image reported by the isolated daemon.
	if err := qualificationCleanupImages(scopedCtr, func() error {
		_, err := runner.Run(ctx, installed.CommandPath, "--namespace", scope, "image", "rm", probeImageRef)
		return err
	}, probeImageRef, indexRef); err != nil {
		t.Fatal("cleanup_unknown: ", err)
	}
	namespaces, err := qualificationCommand(ctx, env, ctr, "--address", socket, "namespaces", "list", "-q")
	if err != nil {
		t.Fatal("cleanup_unknown: namespace enumeration failed")
	}
	seen := map[string]bool{"default": true, scope: true}
	for _, namespace := range strings.Fields(string(namespaces.Stdout)) {
		seen[namespace] = true
	}
	for namespace := range seen {
		for _, kind := range []string{"containers", "tasks", "images"} {
			got, err := qualificationCommand(ctx, env, ctr, "--address", socket, "--namespace", namespace, kind, "list", "-q")
			if err != nil || len(bytes.TrimSpace(got.Stdout)) != 0 {
				t.Fatalf("cleanup_unknown: isolated namespace %s has uncertain %s", namespace, kind)
			}
		}
	}
	if err := handles.waitExited(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil || !stopped {
		t.Fatalf("cleanup_unknown: daemon stop uncertain: %v", err)
	}
	if err := qualificationOwnedRootUnmounted(root); err != nil {
		t.Fatal(err)
	}

	uninstalled, err := installer.Uninstall(ctx, ManagedRuntimeUninstallRequest{BundleID: bundleID})
	if err != nil || !uninstalled.Removed || !uninstalled.ScopedOnly || uninstalled.Root != installed.Root {
		t.Fatalf("scoped uninstall failed: %v", err)
	}
	doctor, err = installer.Doctor(ctx, doctorReq)
	if err != nil || doctor.Status != ManagedRuntimeLifecycleStatusMissing {
		t.Fatalf("doctor after uninstall: status=%s err=%v", doctor.Status, err)
	}
	if value, err := os.ReadFile(sentinel); err != nil || string(value) != "preserve" {
		t.Fatal("uninstall touched sibling outside bundle root")
	}
	cleanupKnown = true
	t.Logf("rootful managed lifecycle qualification bundle=%s artifact=%s probe=%s image=%s namespace=%s report=%s", bundle.Version,
		bundle.ArtifactDigest, archiveDigest, image, scope, report.Status)
}

// The archive has already been copied and its exact SHA256 verified in our
// private root. The OCI importer stores index.json without rewriting bytes;
// hash that exact member to derive the only permitted extra imported ref.
func qualificationArchiveIndexRef(input io.Reader) (string, error) {
	tr := tar.NewReader(input)
	var ref string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errors.New("invalid owned OCI archive")
		}
		if h.Name != "index.json" {
			continue
		}
		if ref != "" || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 1<<20 {
			return "", errors.New("invalid owned OCI index member")
		}
		d := sha256.New()
		n, err := io.Copy(d, tr)
		if err != nil || n != h.Size {
			return "", errors.New("incomplete owned OCI index member")
		}
		ref = "import@sha256:" + hex.EncodeToString(d.Sum(nil))
	}
	if ref == "" {
		return "", errors.New("missing owned OCI index member")
	}
	return ref, nil
}

type qualificationScopedCommand func(...string) (RuntimeCommandResult, error)

// ctr images list -q emits one exact reference per line. Reject duplicates,
// foreign refs, missing expected refs and all command failures.
func qualificationExpectImageRefs(ctr qualificationScopedCommand, want ...string) error {
	result, err := ctr("images", "list", "-q")
	if err != nil {
		return errors.New("owned image census unavailable")
	}
	var got []string
	if len(result.Stdout) != 0 {
		got = strings.Split(strings.TrimSuffix(string(result.Stdout), "\n"), "\n")
	}
	slices.Sort(got)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return errors.New("owned image census did not match exact expected refs")
	}
	return nil
}

func qualificationCleanupImages(ctr qualificationScopedCommand, deleteTag func() error, tag, indexRef string) error {
	if tag != "localhost/wfcompute-managed-probe:qualification" || !strings.HasPrefix(indexRef, "import@") || !qualificationDigest(strings.TrimPrefix(indexRef, "import@")) {
		return errors.New("unrecognized owned image identity")
	}
	if err := qualificationExpectImageRefs(ctr, tag, indexRef); err != nil {
		return err
	}
	if err := deleteTag(); err != nil {
		return errors.New("owned manifest tag removal failed")
	}
	if err := qualificationExpectImageRefs(ctr, indexRef); err != nil {
		return err
	}
	// ctr delete returns zero on NotFound; require the exact affirmative
	// removal receipt and then independently confirm the scope is empty.
	removed, err := ctr("images", "rm", "--sync", indexRef)
	if err != nil || string(removed.Stdout) != indexRef+"\n" {
		return errors.New("owned OCI index ref removal unconfirmed")
	}
	return qualificationExpectImageRefs(ctr)
}

type qualificationRuntimeRunner struct {
	command, socket, dataRoot, cniConfig, cniPath string
	env                                           []string
	ctr, scope, workspace                         string
	workspaceFD                                   int
	handles                                       *qualificationProcessHandles
}

func (r qualificationRuntimeRunner) LookPath(name string) (string, error) {
	if name != r.command || !filepath.IsAbs(name) {
		return "", errors.New("qualification rejects alternate runtime")
	}
	return exec.LookPath(name)
}

func (r qualificationRuntimeRunner) Run(ctx context.Context, name string, args ...string) (RuntimeCommandResult, error) {
	if _, err := r.LookPath(name); err != nil {
		return RuntimeCommandResult{}, err
	}
	prefix := []string{"--address", r.socket, "--data-root", r.dataRoot, "--cni-netconfpath", r.cniConfig, "--cni-path", r.cniPath}
	if len(args) < 3 || args[2] != "run" {
		return qualificationCommand(ctx, r.env, name, append(prefix, args...)...)
	}
	if args[0] != "--namespace" || args[1] != r.scope || r.scope == "" || r.ctr == "" || r.workspace == "" || r.workspaceFD < 0 || r.handles == nil {
		return RuntimeCommandResult{}, errors.New("managed run scope unavailable")
	}
	value := func(flag string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				return args[i+1]
			}
		}
		return ""
	}
	cname, label, mount := value("--name"), value("--label"), value("-v")
	owner, ok := strings.CutPrefix(label, sandboxOwnerLabel+"=")
	if cname == "" || !ok || owner == "" || mount != r.workspace+":/workspace" {
		return RuntimeCommandResult{}, errors.New("managed run ownership or workspace mismatch")
	}
	// The probe waits for a nonce-bound receipt. Observe the exact live task
	// with real owned-daemon APIs, not a scope value echoed by an image.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		out RuntimeCommandResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := qualificationCommand(runCtx, r.env, name, append(prefix, args...)...)
		done <- result{out, err}
	}()
	observedCtx, stop := context.WithTimeout(runCtx, 10*time.Second)
	defer stop()
	if err := r.observeScope(observedCtx, cname, owner); err != nil {
		cancel()
		res := <-done
		return res.out, errors.Join(err, res.err)
	}
	res := <-done
	return res.out, res.err
}

func (r qualificationRuntimeRunner) observeScope(ctx context.Context, name, owner string) error {
	var nonce string
	for {
		data, err := qualificationReadReady(r.workspaceFD)
		if err == nil {
			nonce = data
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("probe readiness unavailable")
		case <-time.After(50 * time.Millisecond):
		}
	}
	args := []string{"--address", r.socket, "--data-root", r.dataRoot, "--cni-netconfpath", r.cniConfig, "--cni-path", r.cniPath, "--namespace", r.scope, "inspect", name}
	res, err := qualificationCommand(ctx, r.env, r.command, args...)
	if err != nil {
		return errors.New("managed live container inspection failed")
	}
	var containers []struct {
		ID    string `json:"Id"`
		State struct {
			Running bool
			Pid     int
		}
		Config struct{ Labels map[string]string }
	}
	if json.Unmarshal(res.Stdout, &containers) != nil || len(containers) != 1 || containers[0].ID == "" || !containers[0].State.Running || containers[0].State.Pid <= 0 || containers[0].Config.Labels[sandboxOwnerLabel] != owner {
		return errors.New("managed live container identity not verified")
	}
	id := containers[0].ID
	if err := r.handles.capture(containers[0].State.Pid, r.scope, id, r.socket); err != nil {
		return err
	}
	tasks, err := qualificationCommand(ctx, r.env, r.ctr, "--address", r.socket, "--namespace", r.scope, "tasks", "list", "-q")
	if err != nil || !slices.Equal(strings.Fields(string(tasks.Stdout)), []string{id}) {
		return errors.New("exact managed live task absent from expected namespace")
	}
	other, err := qualificationCommand(ctx, r.env, r.ctr, "--address", r.socket, "--namespace", "default", "tasks", "list", "-q")
	if err != nil || len(bytes.TrimSpace(other.Stdout)) != 0 {
		return errors.New("default namespace task visibility not clean")
	}
	data, err := json.Marshal(map[string]string{"nonce": nonce, "scope": r.scope, "task_id": id})
	if err != nil {
		return err
	}
	fd, err := unix.Openat(r.workspaceFD, "scope-receipt.tmp", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	ack := os.NewFile(uintptr(fd), "scope-receipt.tmp")
	_, err = ack.Write(data)
	if err := errors.Join(err, ack.Close()); err != nil {
		return err
	}
	return unix.Renameat2(r.workspaceFD, "scope-receipt.tmp", r.workspaceFD, "scope-receipt", unix.RENAME_NOREPLACE)
}

func qualificationCommand(ctx context.Context, env []string, name string, args ...string) (RuntimeCommandResult, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = env
	// A command's descendants may retain stdout/stderr after the command
	// exits or is canceled. Bound that pipe wait independently of ctx.
	command.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	return RuntimeCommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, err
}

func TestManagedQualificationCommandBoundsInheritedPipes(t *testing.T) {
	// The direct child exits successfully, but a bounded synthetic descendant
	// retains its output pipes beyond WaitDelay. A successful result would
	// mean the command incorrectly accepted an incomplete output stream.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := qualificationCommand(ctx, []string{"PATH=/usr/bin:/bin"}, "/bin/sh", "-c", "sleep 5 &")
	if !errors.Is(err, exec.ErrWaitDelay) {
		t.Fatalf("expected bounded inherited-pipe wait, got %v", err)
	}
}

func qualificationDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") {
		return false
	}
	raw := strings.TrimPrefix(value, "sha256:")
	decoded, err := hex.DecodeString(raw)
	return err == nil && len(decoded) == sha256.Size && raw == strings.ToLower(raw)
}

func TestManagedQualificationRunnerRejectsAlternateRuntime(t *testing.T) {
	r := qualificationRuntimeRunner{command: "/exact/install/bin/nerdctl"}
	for _, path := range []string{"nerdctl", "/usr/bin/nerdctl", "/usr/bin/docker"} {
		if _, err := r.LookPath(path); err == nil {
			t.Fatalf("accepted alternate runtime %s", path)
		}
	}
	if qualificationDigest("sha256:not-a-digest") || qualificationDigest(strings.Repeat("a", 64)) ||
		!qualificationDigest("sha256:"+strings.Repeat("a", 64)) {
		t.Fatal("digest validation failed")
	}
}

// Read the workload-writable marker through the already-open owned workspace,
// never by resolving an arbitrary pathname or following a symlink as root.
func qualificationReadReady(dirFD int) (string, error) {
	fd, err := unix.Openat(dirFD, "ready", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), "ready")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != 64 {
		return "", errors.New("probe ready marker is not an exact 64-byte regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return "", err
	}
	if len(data) != 64 || !qualificationDigest("sha256:"+string(data)) {
		return "", errors.New("probe ready marker malformed or changed")
	}
	return string(data), nil
}

// Both waits are bounded. confirmed means Wait actually returned, not that
// a signal was attempted. A forced kill never yields successful qualification.
func qualificationShutdown(exited <-chan error, term, kill func() error, grace, postKill time.Duration) (bool, error) {
	select {
	case err := <-exited:
		return true, err
	default:
	}
	termErr := term()
	if errors.Is(termErr, os.ErrProcessDone) {
		termErr = nil
	}
	select {
	case err := <-exited:
		return true, errors.Join(termErr, err)
	case <-time.After(grace):
	}
	killErr := kill()
	select {
	case err := <-exited:
		return true, errors.Join(termErr, killErr, err, errors.New("cleanup_unknown: owned daemon required SIGKILL"))
	case <-time.After(postKill):
		return false, errors.Join(termErr, killErr, errors.New("cleanup_unknown: daemon did not report exit after SIGKILL"))
	}
}

// Hold pidfds to the exact observed container task and its owned shim. No
// numeric PID signalling or broad host-process scan is used.
type qualificationProcessHandles struct{ fds []int }

func (h *qualificationProcessHandles) close() {
	for _, fd := range h.fds {
		_ = unix.Close(fd)
	}
	h.fds = nil
}
func (h *qualificationProcessHandles) capture(pid int, scope, id, socket string) error {
	if len(h.fds) != 0 || pid <= 0 {
		return errors.New("invalid or duplicate owned task PID")
	}
	open := func(pid int) (int, error) {
		fd, err := unix.PidfdOpen(pid, 0)
		if err == nil {
			h.fds = append(h.fds, fd)
		}
		return fd, err
	}
	taskFD, err := open(pid)
	if err != nil {
		return errors.New("owned task pidfd unavailable")
	}
	status, err := qualificationReadProc(pid, "status")
	if err != nil {
		return err
	}
	parent := 0
	for _, line := range strings.Split(string(status), "\n") {
		if value, ok := strings.CutPrefix(line, "PPid:"); ok {
			parent, err = strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return err
			}
			break
		}
	}
	if parent <= 0 || parent == pid {
		return errors.New("owned shim parent unavailable")
	}
	shimFD, err := open(parent)
	if err != nil {
		return errors.New("owned shim pidfd unavailable")
	}
	raw, err := qualificationReadProc(parent, "cmdline")
	if err != nil {
		return err
	}
	args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	arg := func(flag string) string {
		for i := 1; i+1 < len(args); i++ {
			if args[i] == flag || args[i] == "-"+flag {
				return args[i+1]
			}
		}
		return ""
	}
	address := arg("-address")
	if len(args) == 0 || filepath.Base(args[0]) != "containerd-shim-runc-v2" || arg("-namespace") != scope || arg("-id") != id || (address != socket && address != "unix://"+socket) {
		return errors.New("owned shim identity not verified")
	}
	live, err := unix.Poll([]unix.PollFd{{Fd: int32(taskFD), Events: unix.POLLIN}, {Fd: int32(shimFD), Events: unix.POLLIN}}, 0)
	if err != nil || live != 0 {
		return errors.New("owned task/shim changed during observation")
	}
	return nil
}
func qualificationReadProc(pid int, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return nil, errors.New("owned process observation unavailable")
	}
	return data, nil
}
func (h *qualificationProcessHandles) waitExited(timeout time.Duration) error {
	if len(h.fds) != 2 {
		return errors.New("cleanup_unknown: exact task/shim pidfds missing")
	}
	deadline := time.Now().Add(timeout)
	for _, fd := range h.fds {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("cleanup_unknown: owned task/shim exit not verified")
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, int(remaining.Milliseconds())+1)
		if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			return errors.New("cleanup_unknown: owned task/shim exit not verified")
		}
	}
	return nil
}
func qualificationOwnedRootUnmounted(root string) error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return errors.New("cleanup_unknown: mount census unavailable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		return errors.New("cleanup_unknown: mount census unavailable")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return errors.New("cleanup_unknown: malformed mount census")
		}
		// Generated /tmp/wfcmq-* has no escaped whitespace. Descendants
		// with escaped names still have this exact absolute path prefix.
		if fields[4] == root || strings.HasPrefix(fields[4], root+"/") {
			return errors.New("cleanup_unknown: mount remains under owned runtime root")
		}
	}
	return nil
}

func TestManagedQualificationReadyMarkerAnchoredAndBounded(t *testing.T) {
	parent := t.TempDir()
	workspace := filepath.Join(parent, "workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ready := filepath.Join(workspace, "ready")
	if _, err := qualificationReadReady(fd); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing marker: %v", err)
	}
	valid := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, data string
		good       bool
	}{{"valid", valid, true}, {"short", valid[:63], false}, {"oversized", valid + "a", false}, {"nonhex", strings.Repeat("g", 64), false}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(ready, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(ready)
			got, err := qualificationReadReady(fd)
			if (err == nil) != tc.good || tc.good && got != valid {
				t.Fatalf("unexpected marker result: %v", err)
			}
		})
	}
	target := filepath.Join(parent, "benign-outside")
	if err := os.WriteFile(target, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ready); err != nil {
		t.Fatal(err)
	}
	if _, err := qualificationReadReady(fd); err == nil {
		t.Fatal("symlink marker accepted")
	}
	if err := os.Remove(ready); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(ready, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := qualificationReadReady(fd); err == nil {
		t.Fatal("FIFO marker accepted")
	}
	if err := os.Remove(ready); err != nil {
		t.Fatal(err)
	}
	// Rename the original directory and replace its pathname. The open FD
	// must continue to read only the original owned directory, not replacement.
	if err := os.WriteFile(ready, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(workspace, workspace+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ready, []byte(strings.Repeat("b", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := qualificationReadReady(fd); err != nil || got != valid {
		t.Fatalf("workspace anchor lost: %v", err)
	}
}

func TestManagedQualificationShutdownRequiresObservedBoundedExit(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		afterTerm, afterKill bool
		confirmed, fail      bool
	}{{"graceful", true, false, true, false}, {"forced but observed", false, true, true, true}, {"unconfirmed", false, false, false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			exited := make(chan error, 1)
			terms, kills := 0, 0
			term := func() error {
				terms++
				if tc.afterTerm {
					exited <- nil
				}
				return nil
			}
			kill := func() error {
				kills++
				if tc.afterKill {
					exited <- nil
				}
				return nil
			}
			confirmed, err := qualificationShutdown(exited, term, kill, 2*time.Millisecond, 2*time.Millisecond)
			if confirmed != tc.confirmed || (err != nil) != tc.fail || terms != 1 || kills != map[bool]int{true: 0, false: 1}[tc.afterTerm] {
				t.Fatalf("confirmed=%t err=%v terms=%d kills=%d", confirmed, err, terms, kills)
			}
		})
	}
}
