package container

import "errors"

// These private, normalized assertions are not a collector, a CDI parser,
// runtime authorization, or an executable identity verifier. A future trusted
// owner boundary must establish every observation independently.
type gpuCDIBackendIdentity struct {
	Owner, Host, Worker, DeviceUUID, DeviceEpoch       string
	BackendGeneration, SpecSHA256, RuntimeConfigSHA256 string
	ExecutableSHA256, EnvironmentSHA256                string
	Engine, Endpoint, Store, Runroot, Profile          string
	OS, Arch, Tool, Backend                            string
	UID                                                uint32
}

type gpuCDIMapping struct {
	UUID, Selector string
}

type gpuCDIProbeIdentity struct {
	Backend                                               gpuCDIBackendIdentity
	Attempt, Generation, Image, ContainerID, SourceSHA256 string
}

type gpuCDIExpectation struct {
	Assignment        gpuDeviceCompileScope
	Backend           gpuCDIBackendIdentity
	Inventory         []string
	Mapping           []gpuCDIMapping
	UnselectedAliases int
	Probe             gpuCDIProbeIdentity
}

type gpuCDIObservation struct {
	Assignment                                                                       gpuDeviceCompileScope
	Backend                                                                          gpuCDIBackendIdentity
	Inventory                                                                        []string
	Mapping                                                                          []gpuCDIMapping
	UnselectedAliases                                                                int
	Probe                                                                            gpuCDIProbeIdentity
	Visible, Excluded                                                                []string
	Current, Dedicated, Physical, OwnerFence, Reservation                            bool
	Local, Rootless, BackendQualified, ImageQualified                                bool
	EffectiveSpecComplete, SelectedEditsExact, NoConflictingHooks, InventoryComplete bool
	ProbeCurrent, ProbeOwned, VisibilityComplete, AssignedOperation                  bool
}

var errGPUCDIQualificationRefused = errors.New("GPU CDI qualification refused")

const gpuCDICensusLimit = 64

func validGPUCDIBackend(s gpuCDIBackendIdentity, a gpuDeviceCompileScope) bool {
	if s.Owner != a.Owner || s.Host != a.Host || s.DeviceUUID != a.DeviceUUID || s.DeviceEpoch != a.DeviceEpoch ||
		s.BackendGeneration != a.BackendGeneration || s.SpecSHA256 != a.SpecSHA256 || s.RuntimeConfigSHA256 != a.RuntimeConfigSHA256 ||
		s.OS != "linux" || s.Arch != "amd64" || s.Tool != "podman" || s.Backend != "nvidia-cdi" ||
		s.UID == 0 || s.Store == s.Runroot || !validGPUDeviceCompileDigest(s.ExecutableSHA256) || !validGPUDeviceCompileDigest(s.EnvironmentSHA256) {
		return false
	}
	for _, token := range []string{s.Worker, s.Engine, s.Endpoint, s.Store, s.Runroot, s.Profile} {
		if !validGPUDeviceCompileToken(token) {
			return false
		}
	}
	return true
}

// Map only canonical physical UUID entries of the complete reviewed effective
// set. Unselected aliases are separately counted and bound by its digest; they
// are not authority to select or apply their edits.
func gpuCDICensus(inventory []string, mappings []gpuCDIMapping, selected string) (map[string]string, bool) {
	if len(inventory) == 0 || len(inventory) > gpuCDICensusLimit || len(mappings) != len(inventory) {
		return nil, false
	}
	devices := make(map[string]string, len(inventory))
	for _, uuid := range inventory {
		if !validGPUDeviceCompileUUID(uuid) {
			return nil, false
		}
		if _, exists := devices[uuid]; exists {
			return nil, false
		}
		devices[uuid] = ""
	}
	for _, m := range mappings {
		if prior, exists := devices[m.UUID]; !exists || prior != "" || m.Selector != "nvidia.com/gpu="+m.UUID {
			return nil, false
		}
		devices[m.UUID] = m.Selector
	}
	if devices[selected] == "" {
		return nil, false
	}
	return devices, true
}

func validGPUCDIProbe(p gpuCDIProbeIdentity, b gpuCDIBackendIdentity, a gpuDeviceCompileScope) bool {
	return p.Backend == b && validGPUDeviceCompileToken(p.Attempt) && p.Attempt != a.Attempt &&
		validGPUDeviceCompileToken(p.Generation) && validGPUDeviceCompileImage(p.Image) && validGPUDeviceCompileImage(a.Image) &&
		p.Image[len(p.Image)-64:] != a.Image[len(a.Image)-64:] &&
		validGPUDeviceCompileDigest(p.ContainerID) && validGPUDeviceCompileDigest(p.SourceSHA256)
}

// qualifyGPUCDIMapping compares independently asserted expected and observed
// identities. It never discovers or launches anything, and it does not grant
// a reservation, establish freshness, prove physical isolation, or count usage.
func qualifyGPUCDIMapping(expected gpuCDIExpectation, observed *gpuCDIObservation) (gpuDeviceCompileQualification, error) {
	refuse := func() (gpuDeviceCompileQualification, error) {
		return gpuDeviceCompileQualification{}, errGPUCDIQualificationRefused
	}
	a := expected.Assignment
	if observed == nil || !validGPUDeviceCompileScope(a) || !validGPUCDIBackend(expected.Backend, a) ||
		observed.Assignment != a || observed.Backend != expected.Backend ||
		expected.UnselectedAliases < 0 || expected.UnselectedAliases > gpuCDICensusLimit || observed.UnselectedAliases != expected.UnselectedAliases {
		return refuse()
	}
	if !observed.Current || !observed.Dedicated || !observed.Physical || !observed.OwnerFence || !observed.Reservation ||
		!observed.Local || !observed.Rootless || !observed.BackendQualified || !observed.ImageQualified ||
		!observed.EffectiveSpecComplete || !observed.SelectedEditsExact || !observed.NoConflictingHooks || !observed.InventoryComplete {
		return refuse()
	}
	want, ok := gpuCDICensus(expected.Inventory, expected.Mapping, a.DeviceUUID)
	if !ok {
		return refuse()
	}
	got, ok := gpuCDICensus(observed.Inventory, observed.Mapping, a.DeviceUUID)
	if !ok || len(want) != len(got) {
		return refuse()
	}
	for uuid, selector := range want {
		if got[uuid] != selector {
			return refuse()
		}
	}
	if !validGPUCDIProbe(expected.Probe, expected.Backend, a) || observed.Probe != expected.Probe ||
		!observed.ProbeCurrent || !observed.ProbeOwned || !observed.VisibilityComplete || !observed.AssignedOperation {
		return refuse()
	}
	if len(observed.Visible) != 1 || observed.Visible[0] != a.DeviceUUID || len(observed.Excluded) != len(want)-1 {
		return refuse()
	}
	excluded := make(map[string]struct{}, len(observed.Excluded))
	for _, uuid := range observed.Excluded {
		if uuid == a.DeviceUUID || want[uuid] == "" {
			return refuse()
		}
		if _, exists := excluded[uuid]; exists {
			return refuse()
		}
		excluded[uuid] = struct{}{}
	}
	return gpuDeviceCompileQualification{Scope: a, Selector: got[a.DeviceUUID], Physical: true, Dedicated: true, Rootless: true,
		CurrentOwnerFence: true, BackendQualified: true, CompleteMapping: true, NoConflictingHooks: true, ImageQualified: true}, nil
}
