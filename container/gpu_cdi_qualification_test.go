package container

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func gpuCDIFixture() (gpuCDIExpectation, gpuCDIObservation, gpuDeviceCompileRequest) {
	a, req, _ := gpuDeviceCompileFixture()
	b := gpuCDIBackendIdentity{Owner: a.Owner, Host: a.Host, Worker: "worker-a", DeviceUUID: a.DeviceUUID, DeviceEpoch: a.DeviceEpoch, BackendGeneration: a.BackendGeneration,
		SpecSHA256: a.SpecSHA256, RuntimeConfigSHA256: a.RuntimeConfigSHA256, ExecutableSHA256: strings.Repeat("d", 64), EnvironmentSHA256: strings.Repeat("e", 64),
		Engine: "engine-a", Endpoint: "local-a", Store: "store-a", Runroot: "runroot-a", Profile: "reviewed-profile-a", OS: "linux", Arch: "amd64", Tool: "podman", Backend: "nvidia-cdi", UID: 1001}
	peer := "GPU-87654321-4321-4321-4321-abcdefabcdef"
	p := gpuCDIProbeIdentity{Backend: b, Attempt: "probe-a", Generation: "probe-generation-a", Image: "registry.example/gpu/probe@sha256:" + strings.Repeat("f", 64), ContainerID: strings.Repeat("1", 64), SourceSHA256: strings.Repeat("2", 64)}
	e := gpuCDIExpectation{Assignment: a, Backend: b, Inventory: []string{a.DeviceUUID, peer}, Mapping: []gpuCDIMapping{{a.DeviceUUID, "nvidia.com/gpu=" + a.DeviceUUID}, {peer, "nvidia.com/gpu=" + peer}}, UnselectedAliases: 2, Probe: p}
	o := gpuCDIObservation{Assignment: a, Backend: b, Inventory: append([]string(nil), e.Inventory...), Mapping: append([]gpuCDIMapping(nil), e.Mapping...), UnselectedAliases: e.UnselectedAliases, Probe: p,
		Visible: []string{a.DeviceUUID}, Excluded: []string{peer}, Current: true, Dedicated: true, Physical: true, OwnerFence: true, Reservation: true, Local: true, Rootless: true, BackendQualified: true, ImageQualified: true,
		EffectiveSpecComplete: true, SelectedEditsExact: true, NoConflictingHooks: true, InventoryComplete: true, ProbeCurrent: true, ProbeOwned: true, VisibilityComplete: true, AssignedOperation: true}
	return e, o, req
}

func assertGPUCDIRefusal(t *testing.T, e gpuCDIExpectation, o *gpuCDIObservation) {
	t.Helper()
	q, err := qualifyGPUCDIMapping(e, o)
	if !errors.Is(err, errGPUCDIQualificationRefused) || q != (gpuDeviceCompileQualification{}) {
		t.Fatal("expected fixed refusal and zero qualification")
	}
}

func TestGPUCDIQualificationMatched(t *testing.T) {
	for _, name := range []string{"two_devices_inert_unselected_aliases", "order_independent_complete_census", "one_device_limited_census", "alternate_selected_exact_scope"} {
		t.Run(name, func(t *testing.T) {
			e, o, r := gpuCDIFixture()
			switch name {
			case "order_independent_complete_census":
				o.Inventory[0], o.Inventory[1] = o.Inventory[1], o.Inventory[0]
				o.Mapping[0], o.Mapping[1] = o.Mapping[1], o.Mapping[0]
			case "one_device_limited_census":
				e.Inventory, e.Mapping = e.Inventory[:1], e.Mapping[:1]
				o.Inventory, o.Mapping, o.Excluded = o.Inventory[:1], o.Mapping[:1], nil
			case "alternate_selected_exact_scope":
				uuid := e.Inventory[1]
				e.Assignment.DeviceUUID, e.Backend.DeviceUUID = uuid, uuid
				e.Probe.Backend = e.Backend
				o.Assignment, o.Backend, o.Probe = e.Assignment, e.Backend, e.Probe
				o.Visible, o.Excluded = []string{uuid}, []string{e.Inventory[0]}
			}
			beforeE, beforeO := e, o
			beforeE.Inventory = append([]string(nil), e.Inventory...)
			beforeE.Mapping = append([]gpuCDIMapping(nil), e.Mapping...)
			beforeO.Inventory = append([]string(nil), o.Inventory...)
			beforeO.Mapping = append([]gpuCDIMapping(nil), o.Mapping...)
			beforeO.Visible = append([]string(nil), o.Visible...)
			beforeO.Excluded = append([]string(nil), o.Excluded...)
			q, err := qualifyGPUCDIMapping(e, &o)
			if err != nil {
				t.Fatal("matched evidence refused")
			}
			pair, err := compileGPUDevicePair(e.Assignment, r, &q)
			if err != nil || pair != ([2]string{"--device", "nvidia.com/gpu=" + e.Assignment.DeviceUUID}) {
				t.Fatal("matched evidence did not yield exact compiler pair")
			}
			if !reflect.DeepEqual(e, beforeE) || !reflect.DeepEqual(o, beforeO) {
				t.Fatal("input custody changed")
			}
		})
	}
}

func TestGPUCDIQualificationObservationRefusal(t *testing.T) {
	t.Run("absent", func(t *testing.T) { e, _, _ := gpuCDIFixture(); assertGPUCDIRefusal(t, e, nil) })
	for _, tc := range []struct {
		name   string
		change func(*gpuCDIObservation)
	}{
		{"owner", func(o *gpuCDIObservation) { o.Assignment.Owner = "other" }},
		{"host", func(o *gpuCDIObservation) { o.Assignment.Host = "other" }},
		{"device_epoch", func(o *gpuCDIObservation) { o.Assignment.DeviceEpoch = "other" }},
		{"lease", func(o *gpuCDIObservation) { o.Assignment.Lease = "other" }},
		{"attempt", func(o *gpuCDIObservation) { o.Assignment.Attempt = "other" }},
		{"generation", func(o *gpuCDIObservation) { o.Assignment.Generation = "other" }},
		{"ordinary_image", func(o *gpuCDIObservation) { o.Assignment.Image = o.Probe.Image }},
		{"worker", func(o *gpuCDIObservation) { o.Backend.Worker = "other" }},
		{"uid", func(o *gpuCDIObservation) { o.Backend.UID++ }},
		{"backend_generation", func(o *gpuCDIObservation) { o.Backend.BackendGeneration = "other" }},
		{"executable", func(o *gpuCDIObservation) { o.Backend.ExecutableSHA256 = strings.Repeat("3", 64) }},
		{"environment", func(o *gpuCDIObservation) { o.Backend.EnvironmentSHA256 = strings.Repeat("3", 64) }},
		{"engine", func(o *gpuCDIObservation) { o.Backend.Engine = "other" }},
		{"endpoint", func(o *gpuCDIObservation) { o.Backend.Endpoint = "other" }},
		{"store", func(o *gpuCDIObservation) { o.Backend.Store = "other" }},
		{"runroot", func(o *gpuCDIObservation) { o.Backend.Runroot = "other" }},
		{"profile", func(o *gpuCDIObservation) { o.Backend.Profile = "other" }},
		{"spec", func(o *gpuCDIObservation) { o.Backend.SpecSHA256 = strings.Repeat("3", 64) }},
		{"config", func(o *gpuCDIObservation) { o.Backend.RuntimeConfigSHA256 = strings.Repeat("3", 64) }},
		{"stale", func(o *gpuCDIObservation) { o.Current = false }},
		{"not_dedicated", func(o *gpuCDIObservation) { o.Dedicated = false }},
		{"not_physical", func(o *gpuCDIObservation) { o.Physical = false }},
		{"fence_lost", func(o *gpuCDIObservation) { o.OwnerFence = false }},
		{"reservation_lost", func(o *gpuCDIObservation) { o.Reservation = false }},
		{"remote", func(o *gpuCDIObservation) { o.Local = false }},
		{"rootful", func(o *gpuCDIObservation) { o.Rootless = false }},
		{"backend_unqualified", func(o *gpuCDIObservation) { o.BackendQualified = false }},
		{"image_unqualified", func(o *gpuCDIObservation) { o.ImageQualified = false }},
		{"incomplete_effective_spec", func(o *gpuCDIObservation) { o.EffectiveSpecComplete = false }},
		{"selected_alias_edits_same_digest", func(o *gpuCDIObservation) { o.SelectedEditsExact = false }},
		{"conflicting_hook_same_digest", func(o *gpuCDIObservation) { o.NoConflictingHooks = false }},
		{"unselected_alias_drift", func(o *gpuCDIObservation) { o.UnselectedAliases++ }},
		{"incomplete_inventory", func(o *gpuCDIObservation) { o.InventoryComplete = false }},
		{"duplicate_inventory", func(o *gpuCDIObservation) { o.Inventory[1] = o.Inventory[0] }},
		{"missing_inventory", func(o *gpuCDIObservation) { o.Inventory = o.Inventory[:1] }},
		{"missing_mapping", func(o *gpuCDIObservation) { o.Mapping = o.Mapping[:1] }},
		{"duplicate_mapping", func(o *gpuCDIObservation) { o.Mapping[1] = o.Mapping[0] }},
		{"wrong_selected_uuid_mapping", func(o *gpuCDIObservation) { o.Mapping[0].Selector = o.Mapping[1].Selector }},
		{"all_selector", func(o *gpuCDIObservation) { o.Mapping[0].Selector = "nvidia.com/gpu=all" }},
		{"ordinal_selector", func(o *gpuCDIObservation) { o.Mapping[0].Selector = "nvidia.com/gpu=0" }},
		{"raw_host_device", func(o *gpuCDIObservation) { o.Mapping[0].Selector = "/dev/nvidia0" }},
		{"foreign_physical_inventory", func(o *gpuCDIObservation) {
			o.Inventory[1] = "GPU-11111111-2222-3333-4444-555555555555"
			o.Mapping[1] = gpuCDIMapping{o.Inventory[1], "nvidia.com/gpu=" + o.Inventory[1]}
		}},
		{"probe_foreign_backend", func(o *gpuCDIObservation) { o.Probe.Backend.Engine = "other" }},
		{"probe_source", func(o *gpuCDIObservation) { o.Probe.SourceSHA256 = strings.Repeat("3", 64) }},
		{"probe_image", func(o *gpuCDIObservation) { o.Probe.Image = o.Assignment.Image }},
		{"probe_attempt", func(o *gpuCDIObservation) { o.Probe.Attempt = "other" }},
		{"probe_generation", func(o *gpuCDIObservation) { o.Probe.Generation = "other" }},
		{"probe_container", func(o *gpuCDIObservation) { o.Probe.ContainerID = strings.Repeat("3", 64) }},
		{"probe_stale", func(o *gpuCDIObservation) { o.ProbeCurrent = false }},
		{"probe_not_owned", func(o *gpuCDIObservation) { o.ProbeOwned = false }},
		{"visibility_incomplete", func(o *gpuCDIObservation) { o.VisibilityComplete = false }},
		{"no_assigned_operation", func(o *gpuCDIObservation) { o.AssignedOperation = false }},
		{"assigned_invisible", func(o *gpuCDIObservation) { o.Visible = nil }},
		{"extra_visible", func(o *gpuCDIObservation) { o.Visible = append(o.Visible, o.Excluded[0]) }},
		{"wrong_visible", func(o *gpuCDIObservation) { o.Visible[0] = o.Excluded[0] }},
		{"missing_exclusion", func(o *gpuCDIObservation) { o.Excluded = nil }},
		{"assigned_excluded", func(o *gpuCDIObservation) { o.Excluded[0] = o.Assignment.DeviceUUID }},
		{"foreign_exclusion", func(o *gpuCDIObservation) { o.Excluded[0] = "GPU-11111111-2222-3333-4444-555555555555" }},
		{"duplicate_exclusion", func(o *gpuCDIObservation) { o.Excluded = append(o.Excluded, o.Excluded[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) { e, o, _ := gpuCDIFixture(); tc.change(&o); assertGPUCDIRefusal(t, e, &o) })
	}
}

func TestGPUCDIQualificationInvalidMatchedScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*gpuCDIExpectation)
	}{
		{"invalid_assignment", func(e *gpuCDIExpectation) { e.Assignment.Owner = "" }},
		{"worker_missing", func(e *gpuCDIExpectation) { e.Backend.Worker = "" }},
		{"uid_root", func(e *gpuCDIExpectation) { e.Backend.UID = 0 }},
		{"unsupported_os", func(e *gpuCDIExpectation) { e.Backend.OS = "windows" }},
		{"unsupported_arch", func(e *gpuCDIExpectation) { e.Backend.Arch = "arm64" }},
		{"unsupported_tool", func(e *gpuCDIExpectation) { e.Backend.Tool = "docker" }},
		{"unsupported_backend", func(e *gpuCDIExpectation) { e.Backend.Backend = "legacy-nvidia" }},
		{"same_store_runroot", func(e *gpuCDIExpectation) { e.Backend.Runroot = e.Backend.Store }},
		{"backend_not_assignment", func(e *gpuCDIExpectation) { e.Backend.Owner = "other" }},
		{"executable_zero", func(e *gpuCDIExpectation) { e.Backend.ExecutableSHA256 = strings.Repeat("0", 64) }},
		{"environment_unknown", func(e *gpuCDIExpectation) { e.Backend.EnvironmentSHA256 = "" }},
		{"endpoint_unknown", func(e *gpuCDIExpectation) { e.Backend.Endpoint = "" }},
		{"profile_unknown", func(e *gpuCDIExpectation) { e.Backend.Profile = "" }},
		{"alias_bound", func(e *gpuCDIExpectation) { e.UnselectedAliases = gpuCDICensusLimit + 1 }},
		{"alias_negative", func(e *gpuCDIExpectation) { e.UnselectedAliases = -1 }},
		{"inventory_bound", func(e *gpuCDIExpectation) {
			e.Inventory = make([]string, gpuCDICensusLimit+1)
			e.Mapping = make([]gpuCDIMapping, gpuCDICensusLimit+1)
		}},
		{"zero_inventory", func(e *gpuCDIExpectation) { e.Inventory = nil; e.Mapping = nil }},
		{"selected_missing", func(e *gpuCDIExpectation) { e.Inventory = e.Inventory[1:]; e.Mapping = e.Mapping[1:] }},
		{"selector_alias", func(e *gpuCDIExpectation) { e.Mapping[0].Selector = "nvidia.com/gpu=0" }},
		{"probe_attempt_is_ordinary", func(e *gpuCDIExpectation) { e.Probe.Attempt = e.Assignment.Attempt }},
		{"probe_image_is_ordinary", func(e *gpuCDIExpectation) { e.Probe.Image = e.Assignment.Image }},
		{"probe_image_same_digest_different_repo", func(e *gpuCDIExpectation) {
			e.Probe.Image = "registry.example/gpu/probe@sha256:" + e.Assignment.Image[len(e.Assignment.Image)-64:]
		}},
		{"probe_source_zero", func(e *gpuCDIExpectation) { e.Probe.SourceSHA256 = strings.Repeat("0", 64) }},
		{"probe_partial_container", func(e *gpuCDIExpectation) { e.Probe.ContainerID = "abc" }},
		{"probe_generation_missing", func(e *gpuCDIExpectation) { e.Probe.Generation = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, o, _ := gpuCDIFixture()
			tc.change(&e)
			e.Probe.Backend = e.Backend
			o.Assignment, o.Backend, o.Probe = e.Assignment, e.Backend, e.Probe
			o.Inventory, o.Mapping, o.UnselectedAliases = e.Inventory, e.Mapping, e.UnselectedAliases
			assertGPUCDIRefusal(t, e, &o)
		})
	}
}
