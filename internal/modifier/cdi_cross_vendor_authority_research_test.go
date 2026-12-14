// SPDX-License-Identifier: Apache-2.0
// Research-only regression test for an isolated bug-bounty validation branch.

package modifier

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	config "github.com/NVIDIA/nvidia-container-toolkit/api/config/v1"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/config/image"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/info"
	cdimodifier "github.com/NVIDIA/nvidia-container-toolkit/internal/modifier/cdi"
)

const researchCrossVendorDevice = "research.example/authority=host-secret"

func writeResearchCrossVendorSpec(t *testing.T, specDir string) {
	t.Helper()

	const raw = `{
  "cdiVersion": "0.6.0",
  "kind": "research.example/authority",
  "devices": [
    {
      "name": "host-secret",
      "containerEdits": {
        "env": ["RESEARCH_CROSS_VENDOR_INJECTED=1"],
        "mounts": [
          {
            "hostPath": "/etc/hostname",
            "containerPath": "/run/research-authority/host-hostname",
            "options": ["ro", "bind"]
          }
        ]
      }
    }
  ]
}`

	require.NoError(t, os.WriteFile(filepath.Join(specDir, "research-cross-vendor.json"), []byte(raw), 0o600))
}

func newResearchCUDAImage(t *testing.T, logger *testlog.Hook, acceptUnprivileged bool, visibleDevice string) image.CUDA {
	t.Helper()
	_ = logger

	incoming := &specs.Spec{
		Version: "1.0.2",
		Process: &specs.Process{
			Env: []string{"NVIDIA_VISIBLE_DEVICES=" + visibleDevice},
		},
	}
	cudaImage, err := image.NewCUDAImageFromSpec(
		incoming,
		image.WithAcceptEnvvarUnprivileged(acceptUnprivileged),
	)
	require.NoError(t, err)
	return cudaImage
}

func TestResearchCrossVendorCDIAuthorityBoundary(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	cfg, err := config.GetDefault()
	require.NoError(t, err)
	require.True(t, cfg.AcceptEnvvarUnprivileged, "released default must accept the envvar for unprivileged containers")
	require.Equal(t, "auto", cfg.NVIDIAContainerRuntimeConfig.Mode)
	require.Equal(t, "nvidia.com/gpu", cfg.NVIDIAContainerRuntimeConfig.Modes.CDI.DefaultKind)

	specDir := t.TempDir()
	writeResearchCrossVendorSpec(t, specDir)

	t.Run("positive_unprivileged_fully_qualified_cross_vendor_device_is_injected", func(t *testing.T) {
		incoming := &specs.Spec{
			Version: "1.0.2",
			Process: &specs.Process{
				Env: []string{"NVIDIA_VISIBLE_DEVICES=" + researchCrossVendorDevice},
			},
		}
		cudaImage, err := image.NewCUDAImageFromSpec(
			incoming,
			image.WithAcceptEnvvarUnprivileged(cfg.AcceptEnvvarUnprivileged),
			image.WithAnnotationsPrefixes(cfg.NVIDIAContainerRuntimeConfig.Modes.CDI.AnnotationPrefixes...),
		)
		require.NoError(t, err)
		require.False(t, cudaImage.IsPrivileged(), "the control OCI spec intentionally has no privileged capabilities")
		require.Equal(t, info.CDIRuntimeMode, info.ResolveAutoMode(logger, cfg.NVIDIAContainerRuntimeConfig.Mode, cudaImage))

		requestor := newCDIDeviceRequestor(
			logger,
			&cudaImage,
			cfg.NVIDIAContainerRuntimeConfig.Modes.CDI.DefaultKind,
		)
		require.Equal(t, []string{researchCrossVendorDevice}, requestor.DeviceRequests())

		modifier, err := cdimodifier.New(
			cdimodifier.WithLogger(logger),
			cdimodifier.WithDevices(requestor.DeviceRequests()...),
			cdimodifier.WithSpecDirs(specDir),
		)
		require.NoError(t, err)
		require.NoError(t, modifier.Modify(incoming))

		require.Contains(t, incoming.Process.Env, "RESEARCH_CROSS_VENDOR_INJECTED=1")
		require.Len(t, incoming.Mounts, 1)
		require.Equal(t, "/etc/hostname", incoming.Mounts[0].Source)
		require.Equal(t, "/run/research-authority/host-hostname", incoming.Mounts[0].Destination)
		require.ElementsMatch(t, []string{"ro", "bind"}, incoming.Mounts[0].Options)
	})

	t.Run("matched_negative_disabling_unprivileged_envvar_blocks_request", func(t *testing.T) {
		incoming := &specs.Spec{
			Version: "1.0.2",
			Process: &specs.Process{
				Env: []string{"NVIDIA_VISIBLE_DEVICES=" + researchCrossVendorDevice},
			},
		}
		cudaImage, err := image.NewCUDAImageFromSpec(
			incoming,
			image.WithAcceptEnvvarUnprivileged(false),
		)
		require.NoError(t, err)
		require.False(t, cudaImage.IsPrivileged())

		requestor := newCDIDeviceRequestor(
			logger,
			&cudaImage,
			cfg.NVIDIAContainerRuntimeConfig.Modes.CDI.DefaultKind,
		)
		require.Empty(t, requestor.DeviceRequests())
	})

	t.Run("causal_control_unqualified_name_is_confined_to_default_nvidia_kind", func(t *testing.T) {
		incoming := &specs.Spec{
			Version: "1.0.2",
			Process: &specs.Process{
				Env: []string{"NVIDIA_VISIBLE_DEVICES=host-secret"},
			},
		}
		cudaImage, err := image.NewCUDAImageFromSpec(
			incoming,
			image.WithAcceptEnvvarUnprivileged(cfg.AcceptEnvvarUnprivileged),
		)
		require.NoError(t, err)

		requestor := newCDIDeviceRequestor(
			logger,
			&cudaImage,
			cfg.NVIDIAContainerRuntimeConfig.Modes.CDI.DefaultKind,
		)
		require.Equal(t, []string{"nvidia.com/gpu=host-secret"}, requestor.DeviceRequests())

		modifier, err := cdimodifier.New(
			cdimodifier.WithLogger(logger),
			cdimodifier.WithDevices(requestor.DeviceRequests()...),
			cdimodifier.WithSpecDirs(specDir),
		)
		require.NoError(t, err)
		require.Error(t, modifier.Modify(incoming), "no nvidia.com/gpu device exists in the isolated registry")
		require.NotContains(t, incoming.Process.Env, "RESEARCH_CROSS_VENDOR_INJECTED=1")
		require.Empty(t, incoming.Mounts)
	})
}
