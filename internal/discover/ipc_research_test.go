/**
# Copyright (c) NVIDIA CORPORATION. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
**/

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
	SourceRevision string             `json:"source_revision"`
	DriverRoot     string             `json:"driver_root"`
	MountCount     int                `json:"mount_count"`
	AllWritable    bool               `json:"all_writable"`
	Mounts         []researchIPCMount `json:"mounts"`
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

	require.NoError(t, os.MkdirAll(filepath.Join(driverRoot, "tmp", "nvidia-mps"), 0o770))

	logger, _ := testlog.NewNullLogger()
	discoverer, err := NewIPCDiscoverer(logger, driverRoot)
	require.NoError(t, err)

	mounts, err := discoverer.Mounts()
	require.NoError(t, err)
	require.Len(t, mounts, 3)

	expectedOptions := []string{"nosuid", "nodev", "rbind", "rprivate", "noexec"}
	result := researchIPCResult{
		SourceRevision: os.Getenv("GITHUB_SHA"),
		DriverRoot:     driverRoot,
		MountCount:     len(mounts),
		AllWritable:    true,
	}
	for _, mount := range mounts {
		require.ElementsMatch(t, expectedOptions, mount.Options)
		require.False(t, optionPresent(mount.Options, "ro"))
		result.Mounts = append(result.Mounts, researchIPCMount{
			HostPath: mount.HostPath,
			Path:     mount.Path,
			Options:  append([]string(nil), mount.Options...),
		})
	}

	sort.Slice(result.Mounts, func(i, j int) bool {
		return result.Mounts[i].Path < result.Mounts[j].Path
	})

	payload, err := json.MarshalIndent(result, "", "  ")
	require.NoError(t, err)

	outputPath := os.Getenv("RESEARCH_OUTPUT")
	if outputPath == "" {
		t.Logf("research result: %s", payload)
		return
	}
	require.NoError(t, os.WriteFile(outputPath, append(payload, '\n'), 0o600))
}
