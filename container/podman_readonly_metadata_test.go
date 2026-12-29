package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestPodmanReadOnlyMetadata(t *testing.T) {
	id, digest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	image := "registry.example.test/compute/probe@sha256:" + digest
	want := podmanReadOnlyExpectation{
		UID: 1001, GID: 1001, GraphRoot: "/home/worker/.local/share/containers/storage",
		RunRoot: "/run/user/1001/containers", ConfigFile: "/home/worker/.config/containers/storage.conf",
		OCIRuntimePath: "/usr/bin/runc", ConmonPath: "/usr/bin/conmon", Image: image, ImageID: id,
	}
	const info = `{
 "host":{"os":"linux","arch":"amd64","cgroupVersion":"v2","cgroupManager":"systemd","cgroupControllers":["cpu","memory","pids","io"],"serviceIsRemote":false,
 "security":{"rootless":true,"seccompEnabled":true,"apparmorEnabled":true},
 "idMappings":{"uidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":100000,"size":65536}],
 "gidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":100000,"size":65536}]},
 "ociRuntime":{"name":"runc","path":"/usr/bin/runc"},"conmon":{"path":"/usr/bin/conmon"},"memTotal":1073741824},
 "store":{"graphRoot":"/home/worker/.local/share/containers/storage","runRoot":"/run/user/1001/containers","configFile":"/home/worker/.config/containers/storage.conf","graphDriverName":"overlay"},
 "version":{"Version":"4.9.3","OsArch":"linux/amd64"},
 "registries":{"search":["registry.example.test"]}}`
	img := fmt.Sprintf(`[{"Id":%q,"Digest":%q,"RepoDigests":[%q],"Architecture":"amd64","Os":"linux","Config":{"Cmd":["probe"],"Env":["PATH=/usr/bin"]},"ManifestType":"application/vnd.oci.image.manifest.v1+json"}]`, id, "sha256:"+digest, image)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	req := SandboxRunRequest{Image: image, Workspace: workspace, ReadOnlyWorkspace: true, Network: "none",
		Limits: core.ResourceLimits{CPUPercent: 100, MemoryBytes: 64 << 20, WorkspaceBytes: 1024}}
	replace := func(s, old, new string) string { return strings.Replace(s, old, new, 1) }
	for _, tc := range []struct {
		name, info, image string
		pass              bool
	}{
		{"matched_documented_shape", info, img, true},
		{"no_volumes_explicit_empty", info, replace(img, `"Config":{`, `"Config":{"Volumes":{},`), true},
		{"unrelated_metadata_ignored", replace(info, `"memTotal":1073741824`, `"memTotal":1,"cpuUtilization":{"idlePercent":3}`), img, true},
		{"missing_info", "", img, false},
		{"null_info", "null", img, false},
		{"remote", replace(info, `"serviceIsRemote":false`, `"serviceIsRemote":true`), img, false},
		{"remote_missing", replace(info, `"serviceIsRemote":false,`, ""), img, false},
		{"remote_null", replace(info, `"serviceIsRemote":false`, `"serviceIsRemote":null`), img, false},
		{"rootful", replace(info, `"rootless":true`, `"rootless":false`), img, false},
		{"rootless_null", replace(info, `"rootless":true`, `"rootless":null`), img, false},
		{"rootless_missing", replace(info, `"rootless":true,`, ""), img, false},
		{"seccomp_off", replace(info, `"seccompEnabled":true`, `"seccompEnabled":false`), img, false},
		{"other_os", replace(info, `"os":"linux"`, `"os":"darwin"`), img, false},
		{"other_arch", replace(info, `"arch":"amd64"`, `"arch":"arm64"`), img, false},
		{"cgroup_v1", replace(info, `"cgroupVersion":"v2"`, `"cgroupVersion":"v1"`), img, false},
		{"cgroupfs", replace(info, `"cgroupManager":"systemd"`, `"cgroupManager":"cgroupfs"`), img, false},
		{"no_cpu", replace(info, `"cpu","memory","pids","io"`, `"memory","pids","io"`), img, false},
		{"no_memory", replace(info, `"cpu","memory","pids","io"`, `"cpu","pids","io"`), img, false},
		{"no_pids", replace(info, `"cpu","memory","pids","io"`, `"cpu","memory","io"`), img, false},
		{"duplicate_controller", replace(info, `"cpu","memory","pids","io"`, `"cpu","memory","pids","cpu"`), img, false},
		{"unknown_controller", replace(info, `"cpu","memory","pids","io"`, `"cpu","memory","pids","foreign"`), img, false},
		{"null_controllers", replace(info, `["cpu","memory","pids","io"]`, "null"), img, false},
		{"empty_controllers", replace(info, `["cpu","memory","pids","io"]`, "[]"), img, false},
		{"wrong_uid", replace(info, `"host_id":1001`, `"host_id":1002`), img, false},
		{"wrong_gid", replace(info, `"gidmap":[{"container_id":0,"host_id":1001`, `"gidmap":[{"container_id":0,"host_id":1002`), img, false},
		{"missing_owner_interval", replace(info, `"uidmap":[{"container_id":0,"host_id":1001,"size":1},`, `"uidmap":[`), img, false},
		{"uid_range_overlap", replace(info, `"container_id":1,"host_id":100000`, `"container_id":0,"host_id":100000`), img, false},
		{"uid_host_overlap", replace(info, `"container_id":1,"host_id":100000`, `"container_id":1,"host_id":1001`), img, false},
		{"uid_host_zero", replace(info, `"container_id":1,"host_id":100000`, `"container_id":1,"host_id":0`), img, false},
		{"uid_range_overflow", replace(info, `"size":65536`, `"size":4294967296`), img, false},
		{"uid_host_sentinel", replace(info, `"container_id":1,"host_id":100000,"size":65536`, `"container_id":1,"host_id":4294967295,"size":1`), img, false},
		{"uid_container_sentinel", replace(info, `"container_id":1,"host_id":100000,"size":65536`, `"container_id":4294967295,"host_id":100000,"size":1`), img, false},
		{"uid_last_valid_interval", replace(info, `"container_id":1,"host_id":100000,"size":65536`, `"container_id":4294967294,"host_id":4294967294,"size":1`), img, true},
		{"uid_null_value", replace(info, `"container_id":0`, `"container_id":null`), img, false},
		{"uid_unknown_field", replace(info, `"container_id":0`, `"foreign":0,"container_id":0`), img, false},
		{"other_oci", replace(info, `"name":"runc"`, `"name":"crun"`), img, false},
		{"other_oci_path", replace(info, want.OCIRuntimePath, "/other/runc"), img, false},
		{"other_conmon", replace(info, want.ConmonPath, "/other/conmon"), img, false},
		{"foreign_store", replace(info, want.GraphRoot, "/other/storage"), img, false},
		{"foreign_runroot", replace(info, want.RunRoot, "/other/runroot"), img, false},
		{"foreign_config", replace(info, want.ConfigFile, "/other/storage.conf"), img, false},
		{"other_storage_driver", replace(info, `"graphDriverName":"overlay"`, `"graphDriverName":"vfs"`), img, false},
		{"unknown_version", replace(info, `"Version":"4.9.3"`, `"Version":"5.0.0"`), img, false},
		{"wrong_version_osarch", replace(info, `"OsArch":"linux/amd64"`, `"OsArch":"linux/arm64"`), img, false},
		{"duplicate_rootless", replace(info, `"rootless":true`, `"rootless":false,"rootless":true`), img, false},
		{"fold_alias_rootless", replace(info, `"rootless":true`, `"Rootless":false,"rootless":true`), img, false},
		{"escaped_rootless", replace(info, `"rootless"`, `"\u0072ootless"`), img, false},
		{"case_alias_store", replace(info, `"store"`, `"Store"`), img, false},
		{"duplicate_unrelated_nested", replace(info, `"registries":{"search"`, `"registries":{"search":[],"search"`), img, false},
		{"malformed_info", info[:len(info)-1], img, false},
		{"trailing_info", info + " null", img, false},
		{"invalid_utf8", replace(info, "linux", "\xff"), img, false},
		{"over_info_cap", info + strings.Repeat(" ", podmanReadOnlyMetadataMax), img, false},
		{"absent_image", info, "[]", false},
		{"null_image", info, "null", false},
		{"many_images", info, img[:len(img)-1] + "," + img[1:], false},
		{"wrong_image_id", info, replace(img, id, strings.Repeat("c", 64)), false},
		{"wrong_digest", info, replace(img, "sha256:"+digest, "sha256:"+strings.Repeat("d", 64)), false},
		{"wrong_repo_digest", info, replace(img, image, "registry.example.test/compute/foreign@sha256:"+digest), false},
		{"duplicate_repo_digest", info, replace(img, fmt.Sprintf("%q", image), fmt.Sprintf("%q,%q", image, image)), false},
		{"mutable_repo_tag", info, replace(img, image, "registry.example.test/compute/probe:latest"), false},
		{"wrong_image_platform", info, replace(img, `"Architecture":"amd64"`, `"Architecture":"arm64"`), false},
		{"wrong_image_os", info, replace(img, `"Os":"linux"`, `"Os":"windows"`), false},
		{"missing_config", info, replace(img, `"Config":{"Cmd":["probe"],"Env":["PATH=/usr/bin"]},`, ""), false},
		{"null_config", info, replace(img, `"Config":{"Cmd":["probe"],"Env":["PATH=/usr/bin"]}`, `"Config":null`), false},
		{"image_volume", info, replace(img, `"Config":{`, `"Config":{"Volumes":{"/data":{}},`), false},
		{"null_volumes", info, replace(img, `"Config":{`, `"Config":{"Volumes":null,`), false},
		{"wrong_volume_type", info, replace(img, `"Config":{`, `"Config":{"Volumes":[],`), false},
		{"fold_volume_alias", info, replace(img, `"Config":{`, `"Config":{"volumes":{},`), false},
		{"escaped_volume_alias", info, replace(img, `"Config":{`, `"Config":{"\u0056olumes":{},`), false},
		{"duplicate_volumes", info, replace(img, `"Config":{`, `"Config":{"Volumes":{},"Volumes":{},`), false},
		{"trailing_image", info, img + " null", false},
		{"over_image_cap", info, img + strings.Repeat(" ", podmanReadOnlyMetadataMax), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validatePodmanReadOnlyMetadata(t.Context(), req, want, []byte(tc.info), []byte(tc.image))
			if tc.pass {
				if err != nil || got != (podmanReadOnlyMetadata{Version: "4.9.3", ImageID: id, Digest: "sha256:" + digest}) {
					t.Fatal("matched compatibility metadata refused")
				}
			} else if !errors.Is(err, errPodmanReadOnlyMetadataRefused) || got != (podmanReadOnlyMetadata{}) {
				t.Fatal("invalid metadata unexpectedly accepted or disclosed partial evidence")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*SandboxRunRequest, *podmanReadOnlyExpectation)
	}{
		{"ordinary_workspace", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.ReadOnlyWorkspace = false }},
		{"zero_cpu", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Limits.CPUPercent = 0 }},
		{"zero_memory", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Limits.MemoryBytes = 0 }},
		{"zero_workspace", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Limits.WorkspaceBytes = 0 }},
		{"negative_output", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Limits.OutputBytes = -1 }},
		{"writable_rootfs", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.WritableRootFS = true }},
		{"root_user", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.RunAsRoot = true }},
		{"extra_tmpfs", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.ExtraTmpfs = []string{"/extra"} }},
		{"extra_capability", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.AddCapabilities = []string{"ALL"} }},
		{"runtime_scope", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.RuntimeScope.Args = []string{"--remote"} }},
		{"runtime_name", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.RuntimeName = "other" }},
		{"network_other", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Network = "host" }},
		{"environment", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Env = map[string]string{"GPU": "all"} }},
		{"data_mount", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) {
			r.DataMounts = []SandboxMount{{HostPath: "/other", ContainerPath: "/data"}}
		}},
		{"stdin", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { r.Stdin = []byte("other") }},
		{"wrong_request_image", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) {
			r.Image = "registry.example.test/other:latest"
		}},
		{"root_expectation", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.UID = 0 }},
		{"root_group_expectation", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.GID = 0 }},
		{"unmapped_uid_expectation", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.UID = ^uint32(0) }},
		{"unmapped_gid_expectation", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.GID = ^uint32(0) }},
		{"same_store_and_runroot", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.RunRoot = w.GraphRoot }},
		{"unclean_store", func(r *SandboxRunRequest, w *podmanReadOnlyExpectation) { w.GraphRoot += "/../other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w := req, want
			tc.mutate(&r, &w)
			rawInfo := info
			// Match the invalid owner in the corresponding observed map. The
			// sentinel guard, not an ordinary observed/expected mismatch, refuses it.
			switch tc.name {
			case "unmapped_uid_expectation":
				rawInfo = replace(info, `"uidmap":[{"container_id":0,"host_id":1001`, `"uidmap":[{"container_id":0,"host_id":4294967295`)
			case "unmapped_gid_expectation":
				rawInfo = replace(info, `"gidmap":[{"container_id":0,"host_id":1001`, `"gidmap":[{"container_id":0,"host_id":4294967295`)
			}
			got, err := validatePodmanReadOnlyMetadata(t.Context(), r, w, []byte(rawInfo), []byte(img))
			if !errors.Is(err, errPodmanReadOnlyMetadataRefused) || got != (podmanReadOnlyMetadata{}) {
				t.Fatal("invalid request or expected baseline accepted")
			}
		})
	}
	t.Run("common_workspace_limit", func(t *testing.T) {
		r := req
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		r.Workspace = dir
		if err := os.WriteFile(filepath.Join(r.Workspace, "oversize"), make([]byte, 1025), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := validatePodmanReadOnlyMetadata(t.Context(), r, want, []byte(info), []byte(img))
		if !errors.Is(err, errPodmanReadOnlyMetadataRefused) || got != (podmanReadOnlyMetadata{}) {
			t.Fatal("common workspace byte guard bypassed")
		}
	})
	t.Run("common_workspace_symlink", func(t *testing.T) {
		r := req
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		r.Workspace = dir
		if err := os.Symlink("missing", filepath.Join(r.Workspace, "link")); err != nil {
			t.Fatal(err)
		}
		got, err := validatePodmanReadOnlyMetadata(t.Context(), r, want, []byte(info), []byte(img))
		if !errors.Is(err, errPodmanReadOnlyMetadataRefused) || got != (podmanReadOnlyMetadata{}) {
			t.Fatal("common workspace symlink guard bypassed")
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, err := validatePodmanReadOnlyMetadata(ctx, req, want, []byte(info), []byte(img))
		if !errors.Is(err, errPodmanReadOnlyMetadataRefused) || got != (podmanReadOnlyMetadata{}) {
			t.Fatal("canceled preparation accepted")
		}
	})
}
