//go:build linux

package chmod

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/NVIDIA/nvidia-container-toolkit/internal/logger"
)

// TestKM1ChmodHookFollowsRootfsSymlinkOutsideRoot validates the released
// v1.20.2 hook implementation against an attacker-controlled container rootfs.
// The target file is deliberately outside the rootfs and represents a file in
// the hook process' surrounding mount namespace.
func TestKM1ChmodHookFollowsRootfsSymlinkOutsideRoot(t *testing.T) {
	base := t.TempDir()
	rootfs := filepath.Join(base, "rootfs")
	hostDir := filepath.Join(base, "host")
	if err := os.MkdirAll(filepath.Join(rootfs, "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(hostDir, "victim")
	if err := os.WriteFile(victim, []byte("sentinel\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// /dev/dri is a real path emitted by the CDI chmod hook. A malicious image
	// can pre-create it as an absolute symlink before createContainer hooks run.
	if err := os.Symlink(victim, filepath.Join(rootfs, "dev", "dri")); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(base, "state.json")
	state, err := json.Marshal(struct {
		Root string `json:"root"`
	}{Root: rootfs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, state, 0o600); err != nil {
		t.Fatal(err)
	}

	m := command{logger: &logger.NullLogger{}}
	err = m.run(nil, &config{
		paths:         []string{"/dev/dri"},
		mode:          0o755,
		containerSpec: statePath,
	})
	if err != nil {
		t.Fatalf("chmod hook returned error: %v", err)
	}

	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.Mode().Perm(), os.FileMode(0o755); got != want {
		t.Fatalf("outside-root victim mode = %o, want %o", got, want)
	}
}
