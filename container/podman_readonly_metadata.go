package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	core "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

var errPodmanReadOnlyMetadataRefused = errors.New("Podman read-only metadata refused")

// podmanReadOnlyExpectation is an independently supplied compatibility
// baseline, not ownership or runtime authority. Paths are compared only;
// this helper does not open, discover, or authenticate the engine or store.
type podmanReadOnlyExpectation struct {
	UID, GID                                                   uint32
	GraphRoot, RunRoot, ConfigFile, OCIRuntimePath, ConmonPath string
	Image, ImageID                                             string
}

// podmanReadOnlyMetadata contains only matched metadata. It is not evidence
// of enforced resource limits, current device ownership, or safe execution.
type podmanReadOnlyMetadata struct {
	Version, ImageID, Digest string
}

const podmanReadOnlyMetadataMax = 256 << 10

// validatePodmanReadOnlyMetadata is a private preparation check for the
// selected Linux/amd64 Podman 4.9.3 rootless systemd profile. The caller must
// separately establish executable, user, environment, store and cgroup
// provenance, actual kernel resource limits and a safe startup boundary.
// No engine command is invoked and existing Docker policy is unchanged.
func validatePodmanReadOnlyMetadata(ctx context.Context, req SandboxRunRequest, want podmanReadOnlyExpectation, infoJSON, imageJSON []byte) (podmanReadOnlyMetadata, error) {
	refuse := func() (podmanReadOnlyMetadata, error) {
		return podmanReadOnlyMetadata{}, errPodmanReadOnlyMetadataRefused
	}
	if ctx == nil || ctx.Err() != nil || !req.ReadOnlyWorkspace || req.Network != "none" ||
		req.RuntimeName != "" || len(req.RuntimeScope.Args) != 0 || len(req.Env) != 0 ||
		len(req.DataMounts) != 0 || len(req.Stdin) != 0 ||
		req.Limits.Validate() != nil || want.UID == 0 || want.GID == 0 ||
		want.UID == ^uint32(0) || want.GID == ^uint32(0) ||
		req.Image != want.Image || !validGPUDeviceCompileImage(want.Image) || !validGPUDeviceCompileDigest(want.ImageID) ||
		want.GraphRoot == want.RunRoot || !podmanMetadataPath(want.GraphRoot) ||
		!podmanMetadataPath(want.RunRoot) || !podmanMetadataPath(want.ConfigFile) ||
		!podmanMetadataPath(want.OCIRuntimePath) || !podmanMetadataPath(want.ConmonPath) {
		return refuse()
	}
	if err := validateReadOnlyWorkspaceContext(ctx, req); err != nil {
		return refuse()
	}
	for _, raw := range [][]byte{infoJSON, imageJSON} {
		if len(raw) == 0 || len(raw) > podmanReadOnlyMetadataMax || !utf8.Valid(raw) {
			return refuse()
		}
		// Validate the complete bounded document, including unrelated metadata.
		// The exact selected projection below rejects aliases and absent fields.
		var document any
		if core.DecodeStrict(bytes.NewReader(raw), &document) != nil {
			return refuse()
		}
	}
	info, ok := podmanReadOnlyFields(infoJSON, "host", "store", "version")
	if !ok {
		return refuse()
	}
	host, ok := podmanReadOnlyFields(info["host"], "os", "arch", "cgroupVersion", "cgroupManager", "cgroupControllers", "serviceIsRemote", "security", "idMappings", "ociRuntime", "conmon")
	if !ok || !podmanMetadataEquals(host["os"], "linux") || !podmanMetadataEquals(host["arch"], "amd64") ||
		!podmanMetadataEquals(host["cgroupVersion"], "v2") || !podmanMetadataEquals(host["cgroupManager"], "systemd") ||
		!podmanMetadataEquals(host["serviceIsRemote"], false) ||
		!podmanMetadataControllers(host["cgroupControllers"]) {
		return refuse()
	}
	security, ok := podmanReadOnlyFields(host["security"], "rootless", "seccompEnabled")
	if !ok || !podmanMetadataEquals(security["rootless"], true) || !podmanMetadataEquals(security["seccompEnabled"], true) {
		return refuse()
	}
	mapping, ok := podmanReadOnlyFields(host["idMappings"], "uidmap", "gidmap")
	if !ok || !podmanMetadataIDMap(mapping["uidmap"], want.UID) || !podmanMetadataIDMap(mapping["gidmap"], want.GID) {
		return refuse()
	}
	runtime, ok := podmanReadOnlyFields(host["ociRuntime"], "name", "path")
	if !ok || !podmanMetadataEquals(runtime["name"], "runc") || !podmanMetadataEquals(runtime["path"], want.OCIRuntimePath) {
		return refuse()
	}
	conmon, ok := podmanReadOnlyFields(host["conmon"], "path")
	if !ok || !podmanMetadataEquals(conmon["path"], want.ConmonPath) {
		return refuse()
	}
	store, ok := podmanReadOnlyFields(info["store"], "graphRoot", "runRoot", "configFile", "graphDriverName")
	if !ok || !podmanMetadataEquals(store["graphRoot"], want.GraphRoot) ||
		!podmanMetadataEquals(store["runRoot"], want.RunRoot) ||
		!podmanMetadataEquals(store["configFile"], want.ConfigFile) ||
		!podmanMetadataEquals(store["graphDriverName"], "overlay") {
		return refuse()
	}
	version, ok := podmanReadOnlyFields(info["version"], "Version", "OsArch")
	if !ok || !podmanMetadataEquals(version["Version"], "4.9.3") || !podmanMetadataEquals(version["OsArch"], "linux/amd64") {
		return refuse()
	}
	var images []json.RawMessage
	if core.DecodeStrict(bytes.NewReader(imageJSON), &images) != nil || len(images) != 1 {
		return refuse()
	}
	image, ok := podmanReadOnlyFields(images[0], "Id", "Digest", "RepoDigests", "Architecture", "Os", "Config")
	digest := "sha256:" + want.Image[len(want.Image)-64:]
	if !ok || !podmanMetadataEquals(image["Id"], want.ImageID) ||
		!podmanMetadataEquals(image["Digest"], digest) ||
		!podmanMetadataEquals(image["Architecture"], "amd64") ||
		!podmanMetadataEquals(image["Os"], "linux") ||
		!podmanMetadataRepoDigests(image["RepoDigests"], want.Image) {
		return refuse()
	}
	config, ok := podmanReadOnlyFields(image["Config"], "Volumes")
	if !ok {
		return refuse()
	}
	if volumes, present := config["Volumes"]; present {
		empty, ok := podmanReadOnlyFields(volumes)
		if !ok || len(empty) != 0 {
			return refuse()
		}
	}
	if ctx.Err() != nil {
		return refuse()
	}
	return podmanReadOnlyMetadata{Version: "4.9.3", ImageID: want.ImageID, Digest: digest}, nil
}

func podmanMetadataPath(s string) bool {
	return len(s) <= 4096 && path.IsAbs(s) && s != "/" && path.Clean(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

// podmanReadOnlyFields examines each selected object before field decoding.
// Unrelated Podman metadata is not a policy input; exact duplicates within
// this object are refused, and selected fields may have no aliases or
// escaped spellings. Required fields are checked at the caller.
func podmanReadOnlyFields(raw []byte, selected ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	result := make(map[string]json.RawMessage)
	for dec.More() {
		start := dec.InputOffset()
		token, err := dec.Token()
		end := dec.InputOffset()
		key, ok := token.(string)
		if err != nil || !ok || start < 0 || end < start || end > int64(len(raw)) {
			return nil, false
		}
		if _, duplicate := result[key]; duplicate {
			return nil, false
		}
		for _, name := range selected {
			if strings.EqualFold(key, name) {
				span := bytes.TrimSpace(raw[start:end])
				span = bytes.TrimSpace(bytes.TrimPrefix(span, []byte(",")))
				if key != name || !bytes.Equal(span, []byte(`"`+name+`"`)) {
					return nil, false
				}
			}
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		result[key] = value
	}
	last, err := dec.Token()
	if err != nil || last != json.Delim('}') {
		return nil, false
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return result, true
}

func podmanMetadataEquals[T comparable](raw json.RawMessage, want T) bool {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	var got T
	return core.DecodeStrict(bytes.NewReader(raw), &got) == nil && got == want
}

func podmanMetadataControllers(raw json.RawMessage) bool {
	var controllers []json.RawMessage
	if core.DecodeStrict(bytes.NewReader(raw), &controllers) != nil || len(controllers) == 0 || len(controllers) > 32 {
		return false
	}
	seen := make(map[string]bool)
	for _, value := range controllers {
		var name string
		if core.DecodeStrict(bytes.NewReader(value), &name) != nil || name == "" || seen[name] {
			return false
		}
		switch name {
		case "cpu", "memory", "pids", "cpuset", "io", "hugetlb", "rdma", "misc":
		default:
			return false
		}
		seen[name] = true
	}
	return seen["cpu"] && seen["memory"] && seen["pids"]
}

func podmanMetadataIDMap(raw json.RawMessage, owner uint32) bool {
	var rows []json.RawMessage
	if core.DecodeStrict(bytes.NewReader(raw), &rows) != nil || len(rows) == 0 || len(rows) > 64 {
		return false
	}
	type interval struct{ container, host, size uint64 }
	var ranges []interval
	var matched bool
	for _, row := range rows {
		fields, ok := podmanReadOnlyFields(row, "container_id", "host_id", "size")
		if !ok || len(fields) != 3 {
			return false
		}
		var entry interval
		for name, dst := range map[string]*uint64{"container_id": &entry.container, "host_id": &entry.host, "size": &entry.size} {
			value := fields[name]
			if len(value) == 0 || bytes.Equal(bytes.TrimSpace(value), []byte("null")) ||
				core.DecodeStrict(bytes.NewReader(value), dst) != nil {
				return false
			}
		}
		// Linux reserves (uid_t)-1 and (gid_t)-1 as unmapped sentinels.
		// An exclusive interval end may equal that sentinel, never exceed it.
		const unmappedID = uint64((1 << 32) - 1)
		if entry.size == 0 || entry.size > unmappedID || entry.container >= unmappedID || entry.host == 0 || entry.host >= unmappedID ||
			entry.container > unmappedID-entry.size || entry.host > unmappedID-entry.size {
			return false
		}
		for _, prior := range ranges {
			if entry.container < prior.container+prior.size && prior.container < entry.container+entry.size ||
				entry.host < prior.host+prior.size && prior.host < entry.host+entry.size {
				return false
			}
		}
		if entry.container == 0 {
			if entry.host != uint64(owner) || entry.size != 1 {
				return false
			}
			matched = true
		}
		ranges = append(ranges, entry)
	}
	return matched
}

func podmanMetadataRepoDigests(raw json.RawMessage, expected string) bool {
	var refs []json.RawMessage
	if core.DecodeStrict(bytes.NewReader(raw), &refs) != nil || len(refs) == 0 || len(refs) > 64 {
		return false
	}
	seen := make(map[string]bool)
	for _, value := range refs {
		var ref string
		if core.DecodeStrict(bytes.NewReader(value), &ref) != nil || !validGPUDeviceCompileImage(ref) || seen[ref] {
			return false
		}
		seen[ref] = true
	}
	return seen[expected]
}
