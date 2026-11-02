package container

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

type DockerSandboxRuntime struct {
	Tool              string
	RuntimeName       string
	Runner            DockerCommandRunner
	ReadOnlyWorkspace bool
}

type DockerCommandRunner interface {
	CombinedOutput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error)
}

type ExecDockerCommandRunner struct{ MaxOutputBytes int64 }

func (r ExecDockerCommandRunner) CombinedOutput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	return runBoundedProcess(ctx, stdin, r.MaxOutputBytes, name, args...)
}

type dockerRunSpec struct {
	Tool          string
	RuntimeArgs   []string
	Args          []string
	EnvFile       string
	ContainerName string
	Owner         string
}

func (r DockerSandboxRuntime) Available(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tool := firstNonEmpty(r.Tool, "docker")
	out, stderr, err := r.commandRunner().CombinedOutput(ctx, nil, tool, "version")
	out, stderr, err = boundRunnerOutput(out, stderr, err, 0)
	var capture OutputCaptureMetadataProvider
	if errors.As(err, &capture) {
		return controlProcessError(err, "runtime availability output capture failed")
	}
	if err != nil {
		if message := strings.TrimSpace(string(stderr)); message != "" {
			return fmt.Errorf("%w: %s", err, message)
		}
		if message := strings.TrimSpace(string(out)); message != "" {
			return fmt.Errorf("%w: %s", err, message)
		}
	}
	return err
}

func (r DockerSandboxRuntime) Run(ctx context.Context, req SandboxRunRequest) (result SandboxRunResult, runErr error) {
	timeout := defaultDuration(req.Timeout, time.Minute)
	if req.Limits.RuntimeSeconds > 0 && time.Duration(req.Limits.RuntimeSeconds)*time.Second < timeout {
		timeout = time.Duration(req.Limits.RuntimeSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req.ReadOnlyWorkspace = req.ReadOnlyWorkspace || r.ReadOnlyWorkspace
	if err := r.ValidateReadOnlyPolicy(ctx, req); err != nil {
		return SandboxRunResult{}, err
	}
	spec, cleanup, err := r.prepareRunContext(ctx, req)
	if err != nil {
		return SandboxRunResult{}, err
	}
	defer func() { runErr = errors.Join(runErr, cleanup()) }()
	runner := r.Runner
	if runner == nil {
		runner = ExecDockerCommandRunner{MaxOutputBytes: req.Limits.OutputBytes}
	}
	out, stderr, err := runner.CombinedOutput(ctx, req.Stdin, spec.Tool, spec.CommandArgs()...)
	out, stderr, err = boundRunnerOutput(out, stderr, err, req.Limits.OutputBytes)
	var taskCapture OutputCaptureMetadataProvider
	if ctx.Err() != nil && !errors.As(err, &taskCapture) {
		err = &CaptureIncompleteError{Metadata: OutputCaptureMetadata{Complete: false}, Cause: errors.Join(err, ctx.Err())}
		out, stderr = nil, nil
	}
	// Any CLI error may leave a created container running, even with complete
	// stream EOF. Require the same exact ownership proof as canceled runs.
	if err != nil || ctx.Err() != nil {
		err = errors.Join(err, ctx.Err(), r.removeCanceledContainer(spec))
	}
	var capture OutputCaptureMetadataProvider
	if errors.As(err, &capture) {
		// Capture errors carry nonsecret provenance, never output in error text.
	} else if err != nil && len(stderr) > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(stderr)))
	} else if err != nil && len(out) > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	// Measurement failures must not reclassify successful process output as
	// execution-error text; retain output only in its existing result fields.
	workspaceBytes, measureErr := directorySizeContext(ctx, req.Workspace)
	if measureErr != nil {
		err = errors.Join(err, fmt.Errorf("sandbox workspace accounting incomplete: %w", measureErr))
	}
	result = SandboxRunResult{ExitCode: commandExitCode(err), Stdout: out, Stderr: stderr, ResourceUsage: core.ResourceUsage{OutputBytes: int64(len(out) + len(stderr)), WorkspaceBytes: workspaceBytes}}
	result.OutputCapture = OutputCaptureMetadata{Complete: true, StdoutOriginalSizeBytes: int64(len(out)), StderrOriginalSizeBytes: int64(len(stderr))}
	if capture != nil {
		result.OutputCapture = capture.CaptureMetadata()
		if !result.OutputCapture.Complete {
			result.ResourceUsage = core.ResourceUsage{}
		} else {
			result.ResourceUsage.LimitHit = "output"
			result.ResourceUsage.OutputBytes = result.OutputCapture.StdoutOriginalSizeBytes + result.OutputCapture.StderrOriginalSizeBytes
		}
	}
	return result, err
}

func (r DockerSandboxRuntime) commandRunner() DockerCommandRunner {
	if r.Runner != nil {
		return r.Runner
	}
	return ExecDockerCommandRunner{}
}

func (r DockerSandboxRuntime) prepareRun(req SandboxRunRequest) (dockerRunSpec, func() error, error) {
	return r.prepareRunContext(context.Background(), req)
}

func (r DockerSandboxRuntime) prepareRunContext(ctx context.Context, req SandboxRunRequest) (dockerRunSpec, func() error, error) {
	return r.prepareRunProfileContext(ctx, req, false)
}

// prepareProbeRunContext shares protected preparation while retaining the
// existing, stricter conformance profile. No public tuning surface is added.
func (r DockerSandboxRuntime) prepareProbeRunContext(ctx context.Context, req SandboxRunRequest) (dockerRunSpec, func() error, error) {
	return r.prepareRunProfileContext(ctx, req, true)
}

func (r DockerSandboxRuntime) prepareRunProfileContext(ctx context.Context, req SandboxRunRequest, probe bool) (spec dockerRunSpec, cleanup func() error, err error) {
	cleanup = noSandboxCleanup
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
			cleanup = noSandboxCleanup
		}
	}()
	tool := firstNonEmpty(r.Tool, "docker")
	if strings.TrimSpace(req.Workspace) == "" {
		return dockerRunSpec{}, cleanup, errors.New("workspace is required for sandboxed-command")
	}
	workspace, err := filepath.Abs(req.Workspace)
	if err != nil {
		return dockerRunSpec{}, cleanup, fmt.Errorf("resolve workspace: %w", err)
	}
	workspace = filepath.Clean(workspace)
	req.ReadOnlyWorkspace = req.ReadOnlyWorkspace || r.ReadOnlyWorkspace
	if req.ReadOnlyWorkspace {
		if err := validateReadOnlyWorkspaceContext(ctx, req); err != nil {
			return dockerRunSpec{}, cleanup, err
		}
	}
	if req.RunAsRoot {
		restore, err := makeWorkspaceSandboxReadable(workspace)
		if err != nil {
			return dockerRunSpec{}, cleanup, err
		}
		cleanup = func() error { restore(); return nil }
	} else if tool == "nerdctl" && !req.ReadOnlyWorkspace && !probe {
		restore, err := makeWorkspaceSandboxWritable(workspace)
		if err != nil {
			return dockerRunSpec{}, cleanup, err
		}
		cleanup = func() error { restore(); return nil }
	}
	network := sandboxNetwork(req.Network)
	if network == "" {
		return dockerRunSpec{}, cleanup, fmt.Errorf("unsupported sandbox network %q", req.Network)
	}
	// Probe workspaces are already prepared by runtimeBackendConformanceWorkspace;
	// avoid adding a recursive host-tree permission walk to its bounded path.
	pidsLimit, tmpfs := "256", "/tmp:rw,noexec,nosuid,nodev,size=64m"
	if probe {
		pidsLimit, tmpfs = "64", "/tmp:rw,noexec,nosuid,nodev,size=16m"
	}
	args := []string{
		"run",
		"--rm",
		"--pull", "never",
		"--network", network,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", pidsLimit,
		"--tmpfs", tmpfs,
	}
	if req.ReadOnlyWorkspace || probe {
		args = append(args, "--log-driver", "none")
	}
	containerName, err := newSandboxContainerName()
	if err != nil {
		return dockerRunSpec{}, cleanup, err
	}
	owner, err := newSandboxOwner()
	if err != nil {
		return dockerRunSpec{}, cleanup, err
	}
	args = append(args, "--name", containerName, "--label", sandboxOwnerLabel+"="+owner)
	if len(req.Stdin) > 0 {
		args = append(args, "-i")
	}
	if !req.WritableRootFS {
		args = append(args, "--read-only")
	}
	for _, capability := range req.AddCapabilities {
		if err := validateDockerCapability(req, capability); err != nil {
			return dockerRunSpec{}, cleanup, err
		}
		args = append(args, "--cap-add", capability)
	}
	for _, tmpfs := range req.ExtraTmpfs {
		if err := validateDockerTmpfs(req, tmpfs); err != nil {
			return dockerRunSpec{}, cleanup, err
		}
		args = append(args, "--tmpfs", tmpfs)
	}
	if !req.RunAsRoot {
		if tool == "podman" {
			args = append(args, "--userns", "keep-id")
		} else if tool == "nerdctl" {
			args = append(args, "--userns", "host")
		}
		args = append(args, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	}
	if r.RuntimeName != "" {
		args = append(args, "--runtime", r.RuntimeName)
	}
	if req.Limits.MemoryBytes > 0 {
		args = append(args, "--memory", fmt.Sprintf("%d", req.Limits.MemoryBytes))
		if req.ReadOnlyWorkspace {
			args = append(args, "--memory-swap", fmt.Sprintf("%d", req.Limits.MemoryBytes))
		}
	}
	if req.Limits.CPUPercent > 0 {
		args = append(args, "--cpus", fmt.Sprintf("%.2f", float64(req.Limits.CPUPercent)/100))
	}
	workingDir, err := sandboxWorkingDir(req.WorkingDir)
	if err != nil {
		return dockerRunSpec{}, cleanup, err
	}
	mode := "rw"
	if req.ReadOnlyWorkspace {
		mode = "ro"
	}
	args = append(args, "-v", workspace+":/workspace:"+mode, "-w", workingDir)
	for _, mount := range req.DataMounts {
		hostPath, containerPath, err := validateSandboxMount(mount)
		if err != nil {
			return dockerRunSpec{}, cleanup, err
		}
		mode := "rw"
		if mount.ReadOnly {
			mode = "ro"
		}
		args = append(args, "-v", hostPath+":"+containerPath+":"+mode)
	}
	envFile, envCleanup, err := writeDockerEnvFile(req.Env)
	if err != nil {
		return dockerRunSpec{}, cleanup, err
	}
	cleanup = joinCleanup(cleanup, envCleanup)
	if envFile != "" {
		args = append(args, "--env-file", envFile)
	}
	if req.CommandOverridesEntrypoint {
		if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
			return dockerRunSpec{}, cleanup, errors.New("entrypoint override requires a command")
		}
		args = append(args, "--entrypoint", "")
	}
	args = append(args, req.Image)
	args = append(args, req.Command...)
	runtimeScope, err := validateRuntimeScope(tool, req.RuntimeScope)
	if err != nil {
		return dockerRunSpec{}, cleanup, err
	}
	return dockerRunSpec{Tool: tool, RuntimeArgs: runtimeScope.Args, Args: args, EnvFile: envFile, ContainerName: containerName, Owner: owner}, cleanup, nil
}

func (r DockerSandboxRuntime) removeCanceledContainer(spec dockerRunSpec) error {
	if spec.ContainerName == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return removeOwnedSandbox(ctx, r.commandRunner(), spec.Tool, ContainerRuntimeScope{Args: spec.RuntimeArgs}, spec.ContainerName, spec.Owner)
}

func newSandboxContainerName() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate sandbox container name: %w", err)
	}
	return "wfcompute-sandbox-" + hex.EncodeToString(raw[:]), nil
}

func (s dockerRunSpec) CommandArgs() []string {
	return appendRuntimeScopeArgs(ContainerRuntimeScope{Args: s.RuntimeArgs}, s.Args...)
}

func sandboxNetwork(value string) string {
	switch value {
	case "", SandboxNetworkNone:
		return SandboxNetworkNone
	case SandboxNetworkBridge:
		return SandboxNetworkBridge
	default:
		if validManagedSandboxNetwork(value) {
			return value
		}
		return ""
	}
}

func validManagedSandboxNetwork(value string) bool {
	if !strings.HasPrefix(value, "wfcompute-") {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

func makeWorkspaceSandboxReadable(workspace string) (func(), error) {
	original, err := chmodSandboxReadableTree(workspace)
	if err != nil {
		return func() {}, err
	}
	return func() {
		for i := len(original) - 1; i >= 0; i-- {
			_ = os.Chmod(original[i].path, original[i].mode)
		}
	}, nil
}

func makeWorkspaceSandboxWritable(workspace string) (func(), error) {
	original, err := chmodSandboxWritableDirs(workspace)
	if err != nil {
		return func() {}, err
	}
	return func() {
		for i := len(original) - 1; i >= 0; i-- {
			_ = os.Chmod(original[i].path, original[i].mode)
		}
	}, nil
}

type sandboxPathMode struct {
	path string
	mode os.FileMode
}

func chmodSandboxReadableTree(workspace string) ([]sandboxPathMode, error) {
	var original []sandboxPathMode
	err := filepath.WalkDir(workspace, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("stat sandbox workspace path %s: %w", path, err)
		}
		original = append(original, sandboxPathMode{path: path, mode: info.Mode().Perm()})
		switch {
		case info.Mode().IsDir():
			if err := os.Chmod(path, dockerSandboxReadableDirMode(info.Mode().Perm())); err != nil {
				return fmt.Errorf("chmod sandbox workspace dir %s: %w", path, err)
			}
		case info.Mode().IsRegular():
			if err := os.Chmod(path, dockerSandboxReadableFileMode(info.Mode().Perm())); err != nil {
				return fmt.Errorf("chmod sandbox workspace file %s: %w", path, err)
			}
		}
		return nil
	})
	if err != nil {
		for i := len(original) - 1; i >= 0; i-- {
			_ = os.Chmod(original[i].path, original[i].mode)
		}
		return nil, err
	}
	return original, nil
}

func chmodSandboxWritableDirs(workspace string) ([]sandboxPathMode, error) {
	var original []sandboxPathMode
	err := filepath.WalkDir(workspace, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("stat sandbox workspace dir %s: %w", path, err)
		}
		mode := info.Mode().Perm()
		original = append(original, sandboxPathMode{path: path, mode: mode})
		if err := os.Chmod(path, dockerSandboxWritableDirMode(mode)); err != nil {
			return fmt.Errorf("chmod sandbox workspace dir %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		for i := len(original) - 1; i >= 0; i-- {
			_ = os.Chmod(original[i].path, original[i].mode)
		}
		return nil, err
	}
	return original, nil
}

func dockerSandboxReadableDirMode(mode os.FileMode) os.FileMode {
	return (mode | 0o755) & 0o777
}

func dockerSandboxReadableFileMode(mode os.FileMode) os.FileMode {
	if mode&0o111 != 0 {
		return (mode | 0o755) & 0o777
	}
	return (mode | 0o644) & 0o777
}

func dockerSandboxWritableDirMode(mode os.FileMode) os.FileMode {
	return (mode | 0o003) & 0o777
}

func noSandboxCleanup() error { return nil }

type sandboxEnvFileError struct {
	operation string
	cause     error
}

func (e *sandboxEnvFileError) Error() string { return e.operation + " sandbox env file failed" }
func (e *sandboxEnvFileError) Unwrap() error { return e.cause }

func sandboxEnvError(operation string, cause error) error {
	if cause == nil {
		return nil
	}
	return &sandboxEnvFileError{operation: operation, cause: cause}
}

func joinCleanup(first func() error, second func() error) func() error {
	return func() error {
		secondErr := second()
		return errors.Join(secondErr, first())
	}
}

func validateDockerCapability(req SandboxRunRequest, value string) error {
	if value == "" {
		return errors.New("docker capability cannot be empty")
	}
	for _, r := range value {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return fmt.Errorf("invalid docker capability %q", value)
		}
	}
	if !req.RunAsRoot || !slices.Contains([]string{"CHOWN", "FOWNER"}, value) {
		return fmt.Errorf("docker capability %q is not allowed for this sandbox profile", value)
	}
	return nil
}

func validateDockerTmpfs(req SandboxRunRequest, value string) error {
	if value == "" || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\x00\n\r") {
		return fmt.Errorf("invalid docker tmpfs %q", value)
	}
	allowed := []string{"/wfcompute-build:rw,noexec,nosuid,nodev,size=512m"}
	if !req.RunAsRoot || !slices.Contains(allowed, value) {
		return fmt.Errorf("docker tmpfs %q is not allowed for this sandbox profile", value)
	}
	return nil
}

func writeDockerEnvFile(env map[string]string) (string, func() error, error) {
	cleanup := noSandboxCleanup
	if len(env) == 0 {
		return "", cleanup, nil
	}
	file, err := os.CreateTemp("", "wfcompute-sandbox-env-*")
	if err != nil {
		return "", cleanup, sandboxEnvError("create", err)
	}
	path := file.Name()
	cleanup = func() error {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return sandboxEnvError("remove", err)
		}
		return nil
	}
	abort := func(cause error) (string, func() error, error) {
		return "", noSandboxCleanup, errors.Join(cause, sandboxEnvError("close", file.Close()), cleanup())
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return abort(sandboxEnvError("chmod", err))
	}
	writer := bufio.NewWriter(file)
	keys := make([]string, 0, len(env))
	for key := range env {
		if err := validateDockerEnvName(key); err != nil {
			return abort(err)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := env[key]
		if strings.ContainsAny(value, "\x00\r\n") {
			return abort(fmt.Errorf("sandbox env %q contains unsupported newline or NUL", key))
		}
		if _, err := fmt.Fprintf(writer, "%s=%s\n", key, value); err != nil {
			return abort(sandboxEnvError("write", err))
		}
	}
	if err := writer.Flush(); err != nil {
		return abort(sandboxEnvError("flush", err))
	}
	if err := file.Close(); err != nil {
		return "", noSandboxCleanup, errors.Join(sandboxEnvError("close", err), cleanup())
	}
	return path, cleanup, nil
}

func validateDockerEnvName(key string) error {
	if key == "" {
		return errors.New("sandbox env name is required")
	}
	for i, r := range key {
		valid := r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9'
		if !valid {
			return fmt.Errorf("sandbox env name %q is invalid", key)
		}
	}
	return nil
}

func validateSandboxMount(mount SandboxMount) (string, string, error) {
	hostPath := strings.TrimSpace(mount.HostPath)
	containerPath := strings.TrimSpace(mount.ContainerPath)
	if hostPath == "" || containerPath == "" {
		return "", "", errors.New("sandbox mount host and container paths are required")
	}
	absHost, err := filepath.Abs(hostPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve sandbox mount: %w", err)
	}
	absHost = filepath.Clean(absHost)
	if mount.RequiredPrefix != "" {
		prefix, err := filepath.Abs(mount.RequiredPrefix)
		if err != nil {
			return "", "", fmt.Errorf("resolve sandbox mount prefix: %w", err)
		}
		prefix = filepath.Clean(prefix)
		rel, err := filepath.Rel(prefix, absHost)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("sandbox mount %q escapes required prefix", absHost)
		}
	}
	if !strings.HasPrefix(containerPath, "/") || strings.Contains(containerPath, "..") {
		return "", "", fmt.Errorf("sandbox mount container path %q is invalid", containerPath)
	}
	return absHost, filepath.Clean(containerPath), nil
}

func cloneContainerRuntimeScope(scope ContainerRuntimeScope) ContainerRuntimeScope {
	if len(scope.Args) > 0 {
		scope.Args = append([]string(nil), scope.Args...)
	}
	return scope
}

func appendRuntimeScopeArgs(scope ContainerRuntimeScope, args ...string) []string {
	out := append([]string(nil), scope.Args...)
	return append(out, args...)
}

func validateRuntimeScope(tool string, scope ContainerRuntimeScope) (ContainerRuntimeScope, error) {
	if len(scope.Args) == 0 {
		return ContainerRuntimeScope{}, nil
	}
	switch tool {
	case "nerdctl":
		return validateNerdctlRuntimeScope(scope)
	case "podman":
		return validatePodmanRuntimeScope(scope)
	default:
		return ContainerRuntimeScope{}, errors.New("runtime scope args are only supported for podman or nerdctl")
	}
}

func validateNerdctlRuntimeScope(scope ContainerRuntimeScope) (ContainerRuntimeScope, error) {
	if len(scope.Args) != 2 || scope.Args[0] != "--namespace" || strings.TrimSpace(scope.Args[1]) == "" {
		return ContainerRuntimeScope{}, errors.New("runtime scope must be --namespace <name>")
	}
	namespace := scope.Args[1]
	if strings.ContainsAny(namespace, " \t\r\n/:?&#\\\x00") || strings.HasPrefix(namespace, "-") {
		return ContainerRuntimeScope{}, errors.New("runtime scope namespace is invalid")
	}
	return cloneContainerRuntimeScope(scope), nil
}

func validatePodmanRuntimeScope(scope ContainerRuntimeScope) (ContainerRuntimeScope, error) {
	if len(scope.Args) != 4 || scope.Args[0] != "--root" || scope.Args[2] != "--runroot" {
		return ContainerRuntimeScope{}, errors.New("podman runtime scope must be --root <path> --runroot <path>")
	}
	root, err := validatePodmanRuntimeScopePath(scope.Args[1], "root")
	if err != nil {
		return ContainerRuntimeScope{}, fmt.Errorf("podman runtime scope root: %w", err)
	}
	runroot, err := validatePodmanRuntimeScopePath(scope.Args[3], "runroot")
	if err != nil {
		return ContainerRuntimeScope{}, fmt.Errorf("podman runtime scope runroot: %w", err)
	}
	if root == runroot {
		return ContainerRuntimeScope{}, errors.New("podman runtime scope root and runroot must differ")
	}
	if filepath.Dir(root) != filepath.Dir(runroot) {
		return ContainerRuntimeScope{}, errors.New("podman runtime scope root and runroot must share a private parent")
	}
	return ContainerRuntimeScope{Args: []string{"--root", root, "--runroot", runroot}}, nil
}

func validatePodmanRuntimeScopePath(value, name string) (string, error) {
	if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\x00\r\n") || strings.HasPrefix(value, "-") {
		return "", errors.New("path is invalid")
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value {
		return "", errors.New("path must be absolute and clean")
	}
	resolved, err := filepath.EvalSymlinks(value)
	if err != nil {
		return "", err
	}
	resolved = filepath.Clean(resolved)
	if filepath.Base(resolved) != name {
		return "", fmt.Errorf("path %q must end in %q", value, name)
	}
	parent := filepath.Dir(resolved)
	if !validPodmanRuntimeScopeParent(filepath.Base(parent)) {
		return "", fmt.Errorf("path %q must be under a wfcompute-podman-scope-* or wfcps-* private parent", value)
	}
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return "", err
	}
	if !parentInfo.IsDir() {
		return "", fmt.Errorf("parent path %q is not a directory", parent)
	}
	if parentInfo.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("parent path %q must have mode 0700", parent)
	}
	if err := validatePodmanRuntimeScopeOwner(parent, parentInfo); err != nil {
		return "", err
	}
	if err := rejectSymlinkPathComponents(filepath.Dir(value), value); err != nil {
		return "", err
	}
	info, err := os.Stat(value)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path %q is not a directory", value)
	}
	if info.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("path %q must have mode 0700", value)
	}
	if err := validatePodmanRuntimeScopeOwner(resolved, info); err != nil {
		return "", err
	}
	return resolved, nil
}

func validPodmanRuntimeScopeParent(name string) bool {
	for _, prefix := range []string{"wfcompute-podman-scope-", "wfcps-"} {
		suffix, ok := strings.CutPrefix(name, prefix)
		if ok && validPodmanRuntimeScopeParentSuffix(suffix) {
			return true
		}
	}
	return false
}

func validPodmanRuntimeScopeParentSuffix(suffix string) bool {
	if len(suffix) < 8 {
		return false
	}
	for _, r := range suffix {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func sandboxWorkingDir(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "." {
		return "/workspace", nil
	}
	if filepath.IsAbs(value) || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("working_dir is invalid")
	}
	cleaned := filepath.Clean(value)
	if cleaned == "." || cleaned == "" {
		return "/workspace", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", errors.New("working_dir escapes workspace")
	}
	return path.Join("/workspace", filepath.ToSlash(cleaned)), nil
}

func combinedOutputContext(ctx context.Context, name string, args ...string) ([]byte, error) {
	return combinedOutputContextWithStdin(ctx, nil, name, args...)
}

func combinedOutputContextWithStdin(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	stdout, stderr, err := splitOutputContextWithStdin(ctx, stdin, name, args...)
	return append(stdout, stderr...), err
}

func splitOutputContextWithStdin(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	return runBoundedProcess(ctx, stdin, 0, name, args...)
}

func commandExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitCoder interface{ ExitCode() int }
	if errors.As(err, &exitCoder) {
		return exitCoder.ExitCode()
	}
	return -1
}
