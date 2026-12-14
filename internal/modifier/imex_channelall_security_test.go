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

package modifier

import (
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"

	"github.com/NVIDIA/nvidia-container-toolkit/internal/config/image"
)

// TestIMEXChannelAllAliasRequestFlow documents the exact v1.20.2 request flow
// from an unprivileged OCI environment variable to the JIT-CDI IMEX mode ID.
func TestIMEXChannelAllAliasRequestFlow(t *testing.T) {
	cudaImage, err := image.NewCUDAImageFromSpec(
		&specs.Spec{
			Process: &specs.Process{
				Env: []string{"NVIDIA_IMEX_CHANNELS=channelall"},
			},
		},
		image.WithAcceptEnvvarUnprivileged(true),
	)
	require.NoError(t, err)

	requests := imexDevices(cudaImage).DeviceRequests()
	require.Equal(t, []string{"mode=imex,id=channelall"}, requests)

	identifiers := cdiModeIdentfiersFromDevices(requests...)
	require.Equal(t, []string{"imex"}, identifiers.modes)
	require.Equal(t, []string{"channelall"}, identifiers.idsByMode["imex"])

	// The explicitly documented wildcard token is suppressed at the image
	// parser, which makes channelall a materially different input path.
	explicitAllImage, err := image.NewCUDAImageFromSpec(
		&specs.Spec{
			Process: &specs.Process{
				Env: []string{"NVIDIA_IMEX_CHANNELS=all"},
			},
		},
		image.WithAcceptEnvvarUnprivileged(true),
	)
	require.NoError(t, err)
	require.Empty(t, imexDevices(explicitAllImage).DeviceRequests())
}
