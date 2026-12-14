// Copyright 2026 NVIDIA CORPORATION
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nvcdi

import (
	"path/filepath"
	"sort"
	"testing"

	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"tags.cncf.io/container-device-interface/specs-go"

	"github.com/NVIDIA/nvidia-container-toolkit/internal/devices"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/test"
)

// TestIMEXChannelAllAliasEnumeratesAllChannels exercises the exact v1.20.2
// IMEX generator against the repository's synthetic device tree.
func TestIMEXChannelAllAliasEnumeratesAllChannels(t *testing.T) {
	defer devices.SetAllForTest()()

	logger, _ := testlog.NewNullLogger()
	moduleRoot, err := test.GetModuleRoot()
	require.NoError(t, err)
	hostRoot := filepath.Join(moduleRoot, "testdata", "lookup", "rootfs-1")

	lib, err := New(
		WithLogger(logger),
		WithMode(ModeImex),
		WithDriverRoot(hostRoot),
	)
	require.NoError(t, err)

	aliasSpecs, err := lib.GetDeviceSpecsByID("channelall")
	require.NoError(t, err)
	allSpecs, err := lib.GetDeviceSpecsByID("all")
	require.NoError(t, err)
	singleSpecs, err := lib.GetDeviceSpecsByID("channel1")
	require.NoError(t, err)
	_, err = lib.GetDeviceSpecsByID("bogus")
	require.ErrorContains(t, err, "invalid channel ID")

	require.Equal(t, []string{"0", "1", "2047"}, sortedDeviceNames(aliasSpecs))
	require.Equal(t, sortedDeviceNames(allSpecs), sortedDeviceNames(aliasSpecs))
	require.Equal(t, []string{"1"}, sortedDeviceNames(singleSpecs))

	for _, device := range aliasSpecs {
		require.Len(t, device.ContainerEdits.DeviceNodes, 1)
		require.Contains(t, device.ContainerEdits.DeviceNodes[0].Path, "/dev/nvidia-caps-imex-channels/channel")
	}
}

func sortedDeviceNames(deviceSpecs []specs.Device) []string {
	names := make([]string, 0, len(deviceSpecs))
	for _, device := range deviceSpecs {
		names = append(names, device.Name)
	}
	sort.Strings(names)
	return names
}
