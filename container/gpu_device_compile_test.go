package container

import (
	"errors"
	"strings"
	"testing"
)

func gpuDeviceCompileFixture() (gpuDeviceCompileScope, gpuDeviceCompileRequest, gpuDeviceCompileQualification) {
	s := gpuDeviceCompileScope{Owner: "owner-a", Host: "host-a", DeviceUUID: "GPU-12345678-1234-1234-1234-123456789abc", DeviceEpoch: "epoch-a", Lease: "lease-a", Attempt: "attempt-a", Generation: "generation-a", BackendGeneration: "backend-a", SpecSHA256: strings.Repeat("a", 64), RuntimeConfigSHA256: strings.Repeat("b", 64), Image: "registry.example/gpu/work@sha256:" + strings.Repeat("c", 64)}
	r := gpuDeviceCompileRequest{Count: 1, OS: "linux", Arch: "amd64", Tool: "podman", Backend: "nvidia-cdi", Network: "none", Image: s.Image}
	q := gpuDeviceCompileQualification{Scope: s, Selector: "nvidia.com/gpu=GPU-12345678-1234-1234-1234-123456789abc", Physical: true, Dedicated: true, Rootless: true, CurrentOwnerFence: true, BackendQualified: true, CompleteMapping: true, NoConflictingHooks: true, ImageQualified: true}
	return s, r, q
}
func gpuDeviceCompileReject(t *testing.T, s gpuDeviceCompileScope, r gpuDeviceCompileRequest, q *gpuDeviceCompileQualification) {
	t.Helper()
	got, err := compileGPUDevicePair(s, r, q)
	if !errors.Is(err, errGPUDeviceCompileRefused) || got != ([2]string{}) {
		t.Fatalf("refusal got=%q err=%v", got, err)
	}
}
func TestGPUDeviceCompileExactPair(t *testing.T) {
	s, r, q := gpuDeviceCompileFixture()
	before := q
	want := [2]string{"--device", "nvidia.com/gpu=GPU-12345678-1234-1234-1234-123456789abc"}
	for i := 0; i < 2; i++ {
		got, err := compileGPUDevicePair(s, r, &q)
		if err != nil || got != want || q != before {
			t.Fatalf("exact pair got=%q err=%v", got, err)
		}
	}
	t.Run("empty_env_and_options", func(t *testing.T) {
		r.TaskEnv = map[string]string{}
		r.ResolvedEnv = map[string]string{}
		r.ExtraOptions = []string{}
		got, err := compileGPUDevicePair(s, r, &q)
		if err != nil || got != want {
			t.Fatalf("empty nonnil options got=%q err=%v", got, err)
		}
	})
}
func TestGPUDeviceCompileScopeRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*gpuDeviceCompileScope)
	}{
		{"owner", func(s *gpuDeviceCompileScope) { s.Owner = "" }},
		{"host", func(s *gpuDeviceCompileScope) { s.Host = "" }},
		{"device_epoch", func(s *gpuDeviceCompileScope) { s.DeviceEpoch = "" }},
		{"lease", func(s *gpuDeviceCompileScope) { s.Lease = "" }},
		{"attempt", func(s *gpuDeviceCompileScope) { s.Attempt = "" }},
		{"generation", func(s *gpuDeviceCompileScope) { s.Generation = "" }},
		{"backend_generation", func(s *gpuDeviceCompileScope) { s.BackendGeneration = "" }},
		{"long_token", func(s *gpuDeviceCompileScope) { s.Owner = strings.Repeat("a", 129) }},
		{"newline_token", func(s *gpuDeviceCompileScope) { s.Attempt = "hidden\nsecret" }},
		{"uuid_ordinal", func(s *gpuDeviceCompileScope) { s.DeviceUUID = "0" }},
		{"uuid_zero", func(s *gpuDeviceCompileScope) { s.DeviceUUID = "GPU-00000000-0000-0000-0000-000000000000" }},
		{"uuid_alias", func(s *gpuDeviceCompileScope) { s.DeviceUUID = "GPU-12345678-1234-1234-1234-123456789ABC" }},
		{"uuid_partition", func(s *gpuDeviceCompileScope) { s.DeviceUUID = "MIG-12345678-1234-1234-1234-123456789abc" }},
		{"uuid_separator", func(s *gpuDeviceCompileScope) { s.DeviceUUID = "GPU-123456781234-1234-1234-123456789abc" }},
		{"spec_digest_zero", func(s *gpuDeviceCompileScope) { s.SpecSHA256 = strings.Repeat("0", 64) }},
		{"spec_digest_bad", func(s *gpuDeviceCompileScope) { s.SpecSHA256 = strings.Repeat("G", 64) }},
		{"config_digest_short", func(s *gpuDeviceCompileScope) { s.RuntimeConfigSHA256 = "abcd" }},
		{"image_mutable", func(s *gpuDeviceCompileScope) { s.Image = "registry.example/gpu/work:latest" }},
		{"image_just_config_id", func(s *gpuDeviceCompileScope) { s.Image = "sha256:" + strings.Repeat("c", 64) }},
		{"image_option", func(s *gpuDeviceCompileScope) { s.Image = "--privileged@sha256:" + strings.Repeat("c", 64) }},
		{"image_tag_and_digest", func(s *gpuDeviceCompileScope) {
			s.Image = "registry.example/gpu/work:tag@sha256:" + strings.Repeat("c", 64)
		}},
		{"image_empty_segment", func(s *gpuDeviceCompileScope) { s.Image = "registry.example//work@sha256:" + strings.Repeat("c", 64) }},
		{"image_traversal", func(s *gpuDeviceCompileScope) { s.Image = "registry.example/../work@sha256:" + strings.Repeat("c", 64) }},
		{"image_uppercase", func(s *gpuDeviceCompileScope) {
			s.Image = "registry.example/GPU/work@sha256:" + strings.Repeat("c", 64)
		}},
		{"image_bad_registry", func(s *gpuDeviceCompileScope) {
			s.Image = "registry_.example/gpu/work@sha256:" + strings.Repeat("c", 64)
		}},
		{"image_bad_registry_label", func(s *gpuDeviceCompileScope) {
			s.Image = "registry.-example/gpu/work@sha256:" + strings.Repeat("c", 64)
		}},
		{"image_bad_repo_separator", func(s *gpuDeviceCompileScope) {
			s.Image = "registry.example/gpu..work@sha256:" + strings.Repeat("c", 64)
		}},
		{"image_zero_digest", func(s *gpuDeviceCompileScope) {
			s.Image = "registry.example/gpu/work@sha256:" + strings.Repeat("0", 64)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, q := gpuDeviceCompileFixture()
			tc.change(&s)
			r.Image = s.Image
			q.Scope = s
			q.Selector = "nvidia.com/gpu=" + s.DeviceUUID
			gpuDeviceCompileReject(t, s, r, &q)
		})
	}
}
func TestGPUDeviceCompileQualificationRefusal(t *testing.T) {
	t.Run("missing", func(t *testing.T) { s, r, _ := gpuDeviceCompileFixture(); gpuDeviceCompileReject(t, s, r, nil) })
	for _, tc := range []struct {
		name   string
		change func(*gpuDeviceCompileQualification)
	}{
		{"wrong_owner", func(q *gpuDeviceCompileQualification) { q.Scope.Owner = "foreign" }},
		{"wrong_host", func(q *gpuDeviceCompileQualification) { q.Scope.Host = "foreign" }},
		{"wrong_uuid", func(q *gpuDeviceCompileQualification) {
			q.Scope.DeviceUUID = "GPU-87654321-1234-1234-1234-123456789abc"
		}},
		{"wrong_epoch", func(q *gpuDeviceCompileQualification) { q.Scope.DeviceEpoch = "foreign" }},
		{"wrong_lease", func(q *gpuDeviceCompileQualification) { q.Scope.Lease = "foreign" }},
		{"wrong_attempt", func(q *gpuDeviceCompileQualification) { q.Scope.Attempt = "foreign" }},
		{"stale_generation", func(q *gpuDeviceCompileQualification) { q.Scope.Generation = "foreign" }},
		{"stale_backend_generation", func(q *gpuDeviceCompileQualification) { q.Scope.BackendGeneration = "foreign" }},
		{"wrong_spec_digest", func(q *gpuDeviceCompileQualification) { q.Scope.SpecSHA256 = strings.Repeat("d", 64) }},
		{"wrong_runtime_digest", func(q *gpuDeviceCompileQualification) { q.Scope.RuntimeConfigSHA256 = strings.Repeat("d", 64) }},
		{"wrong_image", func(q *gpuDeviceCompileQualification) {
			q.Scope.Image = "registry.example/other@sha256:" + strings.Repeat("d", 64)
		}},
		{"not_physical", func(q *gpuDeviceCompileQualification) { q.Physical = false }},
		{"not_dedicated", func(q *gpuDeviceCompileQualification) { q.Dedicated = false }},
		{"not_rootless", func(q *gpuDeviceCompileQualification) { q.Rootless = false }},
		{"owner_fence_lost", func(q *gpuDeviceCompileQualification) { q.CurrentOwnerFence = false }},
		{"backend_unqualified", func(q *gpuDeviceCompileQualification) { q.BackendQualified = false }},
		{"incomplete_mapping", func(q *gpuDeviceCompileQualification) { q.CompleteMapping = false }},
		{"competing_hooks", func(q *gpuDeviceCompileQualification) { q.NoConflictingHooks = false }},
		{"image_unqualified", func(q *gpuDeviceCompileQualification) { q.ImageQualified = false }},
		{"selector_missing", func(q *gpuDeviceCompileQualification) { q.Selector = "" }},
		{"selector_all", func(q *gpuDeviceCompileQualification) { q.Selector = "nvidia.com/gpu=all" }},
		{"selector_index", func(q *gpuDeviceCompileQualification) { q.Selector = "nvidia.com/gpu=0" }},
		{"selector_wrong_uuid", func(q *gpuDeviceCompileQualification) {
			q.Selector = "nvidia.com/gpu=GPU-87654321-1234-1234-1234-123456789abc"
		}},
		{"selector_host_device", func(q *gpuDeviceCompileQualification) { q.Selector = "/dev/nvidia0" }},
		{"selector_extra_argument", func(q *gpuDeviceCompileQualification) { q.Selector += " --privileged" }},
		{"selector_multiple", func(q *gpuDeviceCompileQualification) { q.Selector += ",nvidia.com/gpu=0" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, q := gpuDeviceCompileFixture()
			tc.change(&q)
			before := q
			gpuDeviceCompileReject(t, s, r, &q)
			if q != before {
				t.Fatal("qualification mutated")
			}
		})
	}
}
func TestGPUDeviceCompileRequestRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*gpuDeviceCompileRequest)
	}{
		{"zero_count", func(r *gpuDeviceCompileRequest) { r.Count = 0 }},
		{"multiple", func(r *gpuDeviceCompileRequest) { r.Count = 2 }},
		{"negative_count", func(r *gpuDeviceCompileRequest) { r.Count = -1 }},
		{"windows", func(r *gpuDeviceCompileRequest) { r.OS = "windows" }},
		{"arm64", func(r *gpuDeviceCompileRequest) { r.Arch = "arm64" }},
		{"docker", func(r *gpuDeviceCompileRequest) { r.Tool = "docker" }},
		{"nerdctl", func(r *gpuDeviceCompileRequest) { r.Tool = "nerdctl" }},
		{"absolute_tool_mode", func(r *gpuDeviceCompileRequest) { r.Tool = "/usr/bin/podman" }},
		{"unsupported_backend", func(r *gpuDeviceCompileRequest) { r.Backend = "legacy-nvidia" }},
		{"bridge_network", func(r *gpuDeviceCompileRequest) { r.Network = "bridge" }},
		{"host_network", func(r *gpuDeviceCompileRequest) { r.Network = "host" }},
		{"wrong_image", func(r *gpuDeviceCompileRequest) { r.Image = "registry.example/other@sha256:" + strings.Repeat("d", 64) }},
		{"root", func(r *gpuDeviceCompileRequest) { r.RunAsRoot = true }},
		{"writable_root", func(r *gpuDeviceCompileRequest) { r.WritableRootFS = true }},
		{"privileged", func(r *gpuDeviceCompileRequest) { r.Privileged = true }},
		{"task_env", func(r *gpuDeviceCompileRequest) { r.TaskEnv = map[string]string{"CUDA_VISIBLE_DEVICES": "all"} }},
		{"resolved_env", func(r *gpuDeviceCompileRequest) { r.ResolvedEnv = map[string]string{"UNRECOGNIZED": "value"} }},
		{"device_mount", func(r *gpuDeviceCompileRequest) { r.DataMounts = []string{"/dev/nvidia0"} }},
		{"capability", func(r *gpuDeviceCompileRequest) { r.AdditionalCapabilities = []string{"SYS_ADMIN"} }},
		{"tmpfs", func(r *gpuDeviceCompileRequest) { r.ExtraTmpfs = []string{"/dev"} }},
		{"scope", func(r *gpuDeviceCompileRequest) { r.RuntimeScope = []string{"--root", "/tmp"} }},
		{"runtime_name", func(r *gpuDeviceCompileRequest) { r.RuntimeName = "nvidia" }},
		{"extra_flag", func(r *gpuDeviceCompileRequest) { r.ExtraOptions = []string{"--security-opt=label=disable"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, q := gpuDeviceCompileFixture()
			tc.change(&r)
			gpuDeviceCompileReject(t, s, r, &q)
		})
	}
}

func TestGPUDeviceCompileImageLengthBoundaries(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("c", 64)
	prefix := "registry.example/"
	hostPrefix := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	for _, tc := range []struct {
		name, image string
		good        bool
	}{
		{"repository_255", prefix + strings.Repeat("a", 128) + "/" + strings.Repeat("b", 126) + digest, true},
		{"repository_256", prefix + strings.Repeat("a", 128) + "/" + strings.Repeat("b", 127) + digest, false},
		{"hostname_253", hostPrefix + strings.Repeat("d", 61) + "/work" + digest, true},
		{"hostname_254", hostPrefix + strings.Repeat("d", 62) + "/work" + digest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, q := gpuDeviceCompileFixture()
			s.Image, r.Image, q.Scope.Image = tc.image, tc.image, tc.image
			if !tc.good {
				gpuDeviceCompileReject(t, s, r, &q)
				return
			}
			got, err := compileGPUDevicePair(s, r, &q)
			if err != nil || got != ([2]string{"--device", q.Selector}) {
				t.Fatalf("boundary accepted pair got=%q err=%v", got, err)
			}
		})
	}
}
