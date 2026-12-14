// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"testing"

	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

type researchIPCMount struct {
	HostPath string   `json:"host_path"`
	Path     string   `json:"container_path"`
	Options  []string `json:"options"`
}

type researchIPCResult struct {
	SourceBaseTag          string             `json:"source_base_tag"`
	SourceBaseCommit       string             `json:"source_base_commit"`
	ResearchRevision       string             `json:"research_revision"`
	DriverRoot             string             `json:"driver_root"`
	MPSDirectoryPresent    bool               `json:"mps_directory_present"`
	MPSDirectoryDiscovered bool               `json:"mps_directory_discovered"`
	MountCount             int                `json:"mount_count"`
	MountsMissingROOption  int                `json:"mounts_missing_ro_option"`
	Mounts                 []researchIPCMount `json:"mounts"`
}

func optionPresent(options []string, expected string) bool {
	for _, option := range options {
		if option == expected {
			return true
		}
	}
	return false
}

// TestResearchIPCMountBehavior executes the released v1.20.2 discoverer against
// isolated synthetic NVIDIA IPC endpoints. It records the generated mount edits
// without contacting a GPU, host daemon, or external service.
func TestResearchIPCMountBehavior(t *testing.T) {
	driverRoot := t.TempDir()

	socketPaths := []string{
		filepath.Join(driverRoot, "run", "nvidia-persistenced", "socket"),
		filepath.Join(driverRoot, "run", "nvidia-fabricmanager", "socket"),
	}
	var listeners []net.Listener
	for _, socketPath := range socketPaths {
		require.NoError(t, os.MkdirAll(filepath.Dir(socketPath), 0o755))
		listener, err := net.Listen("unix", socketPath)
		require.NoError(t, err)
		listeners = append(listeners, listener)
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()

	mpsPath := filepath.Join(driverRoot, "tmp", "nvidia-mps")
	require.NoError(t, os.MkdirAll(mpsPath, 0o770))
	mpsInfo, err := os.Stat(mpsPath)
	require.NoError(t, err)
	require.True(t, mpsInfo.IsDir())

	logger, _ := testlog.NewNullLogger()
	discoverer, err := NewIPCDiscoverer(logger, driverRoot)
	require.NoError(t, err)

	mounts, err := discoverer.Mounts()
	require.NoError(t, err)
	require.Len(t, mounts, 2)

	expectedOptions := []string{"nosuid", "nodev", "rbind", "rprivate", "noexec"}
	result := researchIPCResult{
		SourceBaseTag:        "v1.20.2",
		SourceBaseCommit:     "adbd28c39b60f8eb7e03115b5ac61e58703f0ce7",
		ResearchRevision:     os.Getenv("GITHUB_SHA"),
		DriverRoot:           driverRoot,
		MPSDirectoryPresent:  true,
		MountCount:           len(mounts),
	}
	for _, mount := range mounts {
		require.ElementsMatch(t, expectedOptions, mount.Options)
		if !optionPresent(mount.Options, "ro") {
			result.MountsMissingROOption++
		}
		if mount.Path == "/tmp/nvidia-mps" {
			result.MPSDirectoryDiscovered = true
		}
		result.Mounts = append(result.Mounts, researchIPCMount{
			HostPath: mount.HostPath,
			Path:     mount.Path,
			Options:  append([]string(nil), mount.Options...),
		})
	}

	sort.Slice(result.Mounts, func(i, j int) bool {
		return result.Mounts[i].Path < result.Mounts[j].Path
	})

	require.False(t, result.MPSDirectoryDiscovered)
	require.Equal(t, 2, result.MountsMissingROOption)
	require.ElementsMatch(t, []string{
		"/run/nvidia-fabricmanager/socket",
		"/run/nvidia-persistenced/socket",
	}, []string{result.Mounts[0].Path, result.Mounts[1].Path})

	payload, err := json.MarshalIndent(result, "", "  ")
	require.NoError(t, err)

	outputPath := os.Getenv("RESEARCH_OUTPUT")
	if outputPath == "" {
		t.Logf("research result: %s", payload)
		return
	}
	require.NoError(t, os.WriteFile(outputPath, append(payload, '\n'), 0o600))
}
