package container

import (
	"errors"
	"strings"
)

// Synthetic private local-device assignment vocabulary. An independent
// future owner/runtime boundary must establish every asserted fact. This
// helper performs no I/O, discovery, reservation, launch, or authorization.
type gpuDeviceCompileScope struct {
	Owner, Host, DeviceUUID, DeviceEpoch                      string
	Lease, Attempt, Generation                                string
	BackendGeneration, SpecSHA256, RuntimeConfigSHA256, Image string
}

type gpuDeviceCompileRequest struct {
	Count                                   int
	OS, Arch, Tool, Backend, Network, Image string
	RunAsRoot, WritableRootFS, Privileged   bool
	// No arbitrary extra options are admitted in the first device lane.
	TaskEnv, ResolvedEnv                                                       map[string]string
	DataMounts, AdditionalCapabilities, ExtraTmpfs, RuntimeScope, ExtraOptions []string
	RuntimeName                                                                string
}

type gpuDeviceCompileQualification struct {
	Scope                                                                 gpuDeviceCompileScope
	Selector                                                              string
	Physical, Dedicated, Rootless, CurrentOwnerFence                      bool
	BackendQualified, CompleteMapping, NoConflictingHooks, ImageQualified bool
}

var errGPUDeviceCompileRefused = errors.New("GPU device selection refused")

func validGPUDeviceCompileToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

func validGPUDeviceCompileDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	nonzero := false
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func validGPUDeviceCompileUUID(s string) bool {
	if len(s) != 40 || s[:4] != "GPU-" {
		return false
	}
	nonzero := false
	for i := 4; i < len(s); i++ {
		c := s[i]
		switch i {
		case 12, 17, 22, 27:
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

// This first slice accepts a deliberately narrow canonical registry/repository
// name plus a locked manifest digest. It does not resolve a registry, image
// ID, tag, or prove the image's content/provenance.
func validGPUDeviceCompileImage(s string) bool {
	if len(s) == 0 || len(s) > 512 {
		return false
	}
	name, digest, ok := strings.Cut(s, "@sha256:")
	if !ok || !validGPUDeviceCompileDigest(digest) {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 || len(parts) > 8 || !strings.Contains(parts[0], ".") {
		return false
	}
	// Bound the full DNS hostname and the remote repository path, not just labels.
	if len(parts[0]) > 253 || len(name)-len(parts[0])-1 > 255 {
		return false
	}
	isAlphaNum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for _, label := range strings.Split(parts[0], ".") {
		if len(label) == 0 || len(label) > 63 || !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(isAlphaNum(c) || c == '-') {
				return false
			}
		}
	}
	for _, part := range parts[1:] {
		if len(part) == 0 || len(part) > 128 || !isAlphaNum(part[0]) || !isAlphaNum(part[len(part)-1]) {
			return false
		}
		for i := range len(part) {
			c := part[i]
			if !isAlphaNum(c) && (!(c == '.' || c == '_' || c == '-') || i == 0 || !isAlphaNum(part[i-1])) {
				return false
			}
		}
	}
	return true
}

func validGPUDeviceCompileScope(s gpuDeviceCompileScope) bool {
	return validGPUDeviceCompileToken(s.Owner) && validGPUDeviceCompileToken(s.Host) && validGPUDeviceCompileUUID(s.DeviceUUID) && validGPUDeviceCompileToken(s.DeviceEpoch) &&
		validGPUDeviceCompileToken(s.Lease) && validGPUDeviceCompileToken(s.Attempt) && validGPUDeviceCompileToken(s.Generation) && validGPUDeviceCompileToken(s.BackendGeneration) &&
		validGPUDeviceCompileDigest(s.SpecSHA256) && validGPUDeviceCompileDigest(s.RuntimeConfigSHA256) && validGPUDeviceCompileImage(s.Image)
}

// compileGPUDevicePair returns exactly one device option or no options.
// The qualified selector is not inferred from the UUID: the independently
// supplied mapping must already equal the only admissible canonical form.
// Literal podman is a mode selector, not executable identity. A future
// caller must bind its executable, environment, config, store and scope
// separately and validate current assignment before any effect.
func compileGPUDevicePair(expected gpuDeviceCompileScope, req gpuDeviceCompileRequest, qualified *gpuDeviceCompileQualification) ([2]string, error) {
	refuse := func() ([2]string, error) { return [2]string{}, errGPUDeviceCompileRefused }
	if !validGPUDeviceCompileScope(expected) || qualified == nil || qualified.Scope != expected ||
		req.Count != 1 || req.OS != "linux" || req.Arch != "amd64" || req.Tool != "podman" || req.Backend != "nvidia-cdi" || req.Network != "none" ||
		req.Image != expected.Image || req.RunAsRoot || req.WritableRootFS || req.Privileged ||
		len(req.TaskEnv) != 0 || len(req.ResolvedEnv) != 0 || len(req.DataMounts) != 0 || len(req.AdditionalCapabilities) != 0 || len(req.ExtraTmpfs) != 0 || len(req.RuntimeScope) != 0 || req.RuntimeName != "" || len(req.ExtraOptions) != 0 {
		return refuse()
	}
	if !qualified.Physical || !qualified.Dedicated || !qualified.Rootless || !qualified.CurrentOwnerFence || !qualified.BackendQualified ||
		!qualified.CompleteMapping || !qualified.NoConflictingHooks || !qualified.ImageQualified ||
		qualified.Selector != "nvidia.com/gpu="+expected.DeviceUUID {
		return refuse()
	}
	return [2]string{"--device", qualified.Selector}, nil
}
