//go:build linux

package modifier

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	"github.com/NVIDIA/nvidia-container-toolkit/internal/config/image"
	cdimodifier "github.com/NVIDIA/nvidia-container-toolkit/internal/modifier/cdi"
)

const researchManagementDevice = "management.nvidia.com/gpu=all"

func researchUnprivilegedSpec(visible string) *specs.Spec {
	return &specs.Spec{
		Process: &specs.Process{
			User: specs.User{UID: 65534, GID: 65534},
			Env:  []string{"NVIDIA_VISIBLE_DEVICES=" + visible},
			Capabilities: &specs.LinuxCapabilities{
				Bounding:    []string{},
				Effective:   []string{},
				Inheritable: []string{},
				Permitted:   []string{},
				Ambient:     []string{},
			},
		},
		Linux: &specs.Linux{},
	}
}

func TestResearchUnprivilegedVisibleDevicesCanInjectManagementCDI(t *testing.T) {
	logger, _ := testlog.NewNullLogger()

	specDir := t.TempDir()
	hostMarker := filepath.Join(t.TempDir(), "host-authority-marker")
	require.NoError(t, os.WriteFile(hostMarker, []byte("host-authority\n"), 0o600))

	cdiSpec := fmt.Sprintf(`cdiVersion: "0.5.0"
kind: "management.nvidia.com/gpu"
devices:
  - name: "all"
    containerEdits:
      env:
        - "RESEARCH_MANAGEMENT_CDI_INJECTED=1"
      mounts:
        - hostPath: %q
          containerPath: "/run/research-host-authority"
          options:
            - "bind"
            - "ro"
`, hostMarker)
	require.NoError(t, os.WriteFile(filepath.Join(specDir, "management.yaml"), []byte(cdiSpec), 0o644))

	t.Run("positive unprivileged fully-qualified management request", func(t *testing.T) {
		spec := researchUnprivilegedSpec(researchManagementDevice)
		cudaImage, err := image.NewCUDAImageFromSpec(
			spec,
			image.WithAcceptEnvvarUnprivileged(true),
		)
		require.NoError(t, err)
		require.False(t, cudaImage.IsPrivileged(), "probe must remain non-privileged")

		requests := newCDIDeviceRequestor(logger, &cudaImage, "nvidia.com/gpu").DeviceRequests()
		require.Equal(t, []string{researchManagementDevice}, requests)

		modifier, err := cdimodifier.New(
			cdimodifier.WithLogger(logger),
			cdimodifier.WithDevices(requests...),
			cdimodifier.WithSpecDirs(specDir),
		)
		require.NoError(t, err)
		require.NotNil(t, modifier)
		require.NoError(t, modifier.Modify(spec))

		require.Contains(t, spec.Process.Env, "RESEARCH_MANAGEMENT_CDI_INJECTED=1")
		foundMount := false
		for _, mount := range spec.Mounts {
			if mount.Source == hostMarker && mount.Destination == "/run/research-host-authority" {
				foundMount = true
				break
			}
		}
		require.True(t, foundMount, "the host-defined management CDI mount must be injected")
		t.Logf("RESEARCH_RESULT positive=true privileged=%v request=%s injected_env=true injected_host_mount=true", cudaImage.IsPrivileged(), researchManagementDevice)
	})

	t.Run("negative unprivileged env requests disabled", func(t *testing.T) {
		spec := researchUnprivilegedSpec(researchManagementDevice)
		cudaImage, err := image.NewCUDAImageFromSpec(
			spec,
			image.WithAcceptEnvvarUnprivileged(false),
		)
		require.NoError(t, err)
		require.False(t, cudaImage.IsPrivileged())

		requests := newCDIDeviceRequestor(logger, &cudaImage, "nvidia.com/gpu").DeviceRequests()
		require.Empty(t, requests)
		require.NotContains(t, spec.Process.Env, "RESEARCH_MANAGEMENT_CDI_INJECTED=1")
		t.Logf("RESEARCH_CONTROL accept_unprivileged=false request_count=%d injected=false", len(requests))
	})

	t.Run("negative unqualified gpu request cannot resolve management kind", func(t *testing.T) {
		spec := researchUnprivilegedSpec("all")
		cudaImage, err := image.NewCUDAImageFromSpec(
			spec,
			image.WithAcceptEnvvarUnprivileged(true),
		)
		require.NoError(t, err)

		requests := newCDIDeviceRequestor(logger, &cudaImage, "nvidia.com/gpu").DeviceRequests()
		require.Equal(t, []string{"nvidia.com/gpu=all"}, requests)

		modifier, err := cdimodifier.New(
			cdimodifier.WithLogger(logger),
			cdimodifier.WithDevices(requests...),
			cdimodifier.WithSpecDirs(specDir),
		)
		require.NoError(t, err)
		require.NotNil(t, modifier)
		require.Error(t, modifier.Modify(spec))
		require.NotContains(t, spec.Process.Env, "RESEARCH_MANAGEMENT_CDI_INJECTED=1")
		t.Logf("RESEARCH_CONTROL request=%s resolved=false injected=false", requests[0])
	})
}
