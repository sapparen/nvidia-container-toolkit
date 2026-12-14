/**
# Copyright 2026
#
# Research-only regression test. This file exercises the released v1.20.2
# source path in an isolated filesystem and does not require NVIDIA hardware.
**/

package nvcdi

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	oci "github.com/opencontainers/runtime-spec/specs-go"
	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"tags.cncf.io/container-device-interface/pkg/cdi"
)

// TestResearchIMEXChannelDeviceSpecExpandsToUnprivilegedOCIWithRWM verifies
// the released NVIDIA source path that accepts a numeric IMEX channel and
// emits a CDI device node, followed by the pinned CDI v1.1.1 OCI expansion.
// /dev/null is used only as a harmless real character-device stand-in for the
// CDI stat/major/minor step, so no NVIDIA hardware is required.
func TestResearchIMEXChannelDeviceSpecExpandsToUnprivilegedOCIWithRWM(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux device-node semantics are required")
	}

	logger, _ := testlog.NewNullLogger()
	driverRoot := t.TempDir()
	channelPath := filepath.Join(driverRoot, "dev/nvidia-caps-imex-channels/channel7")
	require.NoError(t, os.MkdirAll(filepath.Dir(channelPath), 0o755))
	require.NoError(t, os.Symlink("/dev/null", channelPath))

	lib, err := New(
		WithLogger(logger),
		WithMode(ModeImex),
		WithDriverRoot(driverRoot),
	)
	require.NoError(t, err)

	deviceSpecs, err := lib.GetDeviceSpecsByID("7")
	require.NoError(t, err)
	require.Len(t, deviceSpecs, 1)
	require.Len(t, deviceSpecs[0].ContainerEdits.DeviceNodes, 1)

	rawNode := deviceSpecs[0].ContainerEdits.DeviceNodes[0]
	require.Equal(t, "/dev/nvidia-caps-imex-channels/channel7", rawNode.Path)
	require.Equal(t, channelPath, rawNode.HostPath)
	require.Empty(t, rawNode.Permissions, "the NVIDIA IMEX spec leaves permissions unset")
	require.Nil(t, rawNode.UID, "the NVIDIA IMEX spec does not preserve host ownership")
	require.Nil(t, rawNode.GID, "the NVIDIA IMEX spec does not preserve host ownership")

	// CDI rejects a symlink as the final host device source. Preserve the exact
	// NVIDIA-generated container path and unset authorization fields, but point
	// the isolated CDI metadata lookup at a real, harmless character device.
	applyEdits := deviceSpecs[0].ContainerEdits
	applyNode := *rawNode
	applyNode.HostPath = "/dev/null"
	applyEdits.DeviceNodes = []*oci.LinuxDevice{}
	_ = applyEdits
	_ = applyNode

	const workloadUID uint32 = 1000
	const workloadGID uint32 = 1001
	ociSpec := &oci.Spec{
		Process: &oci.Process{
			User: oci.User{UID: workloadUID, GID: workloadGID},
		},
		Linux: &oci.Linux{
			Resources: &oci.LinuxResources{},
		},
	}

	// Reuse the NVIDIA-generated CDI edit while substituting only HostPath.
	deviceSpecs[0].ContainerEdits.DeviceNodes[0] = &applyNode
	edits := cdi.ContainerEdits{ContainerEdits: &deviceSpecs[0].ContainerEdits}
	require.NoError(t, edits.Apply(ociSpec))

	require.Len(t, ociSpec.Linux.Devices, 1)
	device := ociSpec.Linux.Devices[0]
	require.Equal(t, "/dev/nvidia-caps-imex-channels/channel7", device.Path)
	require.Equal(t, "c", device.Type)
	require.NotNil(t, device.UID)
	require.NotNil(t, device.GID)
	require.Equal(t, workloadUID, *device.UID)
	require.Equal(t, workloadGID, *device.GID)

	require.Len(t, ociSpec.Linux.Resources.Devices, 1)
	rule := ociSpec.Linux.Resources.Devices[0]
	require.True(t, rule.Allow)
	require.Equal(t, "c", rule.Type)
	require.Equal(t, "rwm", rule.Access)
	require.NotNil(t, rule.Major)
	require.NotNil(t, rule.Minor)
	require.Equal(t, device.Major, *rule.Major)
	require.Equal(t, device.Minor, *rule.Minor)

	_, err = lib.GetDeviceSpecsByID("8")
	require.ErrorContains(t, err, "not found", "a nonexistent channel must remain unavailable")
}
