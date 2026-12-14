package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/NVIDIA/nvidia-container-toolkit/internal/logger"
	"github.com/NVIDIA/nvidia-container-toolkit/pkg/lookup"
)

func TestResearchDriverRootSymlinkResolutionEscapesRoot(t *testing.T) {
	driverRoot := t.TempDir()
	outsideDir := t.TempDir()
	driverLibDir := filepath.Join(driverRoot, "usr", "lib")
	if err := os.MkdirAll(driverLibDir, 0o755); err != nil {
		t.Fatal(err)
	}

	regular := filepath.Join(driverLibDir, "libregular.so.555.1")
	if err := os.WriteFile(regular, []byte("regular"), 0o600); err != nil {
		t.Fatal(err)
	}

	insideTarget := filepath.Join(driverLibDir, "libinside-real.so.555.1")
	if err := os.WriteFile(insideTarget, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	insideLink := filepath.Join(driverLibDir, "libinside.so.555.1")
	if err := os.Symlink(insideTarget, insideLink); err != nil {
		t.Fatal(err)
	}

	outsideTarget := filepath.Join(outsideDir, "host-secret")
	if err := os.WriteFile(outsideTarget, []byte("host-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideLink := filepath.Join(driverLibDir, "libescape.so.555.1")
	if err := os.Symlink(outsideTarget, outsideLink); err != nil {
		t.Fatal(err)
	}

	locator := lookup.NewSymlinkLocator(
		lookup.WithRoot(driverRoot),
		lookup.WithSearchPaths("/usr/lib"),
	)

	tests := []struct {
		name     string
		pattern  string
		wantHost string
		wantPath string
	}{
		{
			name:     "regular-file-remains-confined",
			pattern:  "libregular.so.555.1",
			wantHost: regular,
			wantPath: "/usr/lib/libregular.so.555.1",
		},
		{
			name:     "in-root-symlink-remains-confined",
			pattern:  "libinside.so.555.1",
			wantHost: insideTarget,
			wantPath: "/usr/lib/libinside-real.so.555.1",
		},
		{
			name:     "out-of-root-symlink-becomes-host-mount",
			pattern:  "libescape.so.555.1",
			wantHost: outsideTarget,
			wantPath: outsideTarget,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for iteration := 1; iteration <= 5; iteration++ {
				t.Run(fmt.Sprintf("iteration-%d", iteration), func(t *testing.T) {
					mounts, err := newMounts(
						logger.New(),
						locator,
						driverRoot,
						[]string{tc.pattern},
					).Mounts()
					if err != nil {
						t.Fatalf("Mounts() returned error: %v", err)
					}
					if len(mounts) != 1 {
						t.Fatalf("Mounts() returned %d entries, want 1: %#v", len(mounts), mounts)
					}
					if mounts[0].HostPath != tc.wantHost {
						t.Fatalf("HostPath = %q, want %q", mounts[0].HostPath, tc.wantHost)
					}
					if mounts[0].Path != tc.wantPath {
						t.Fatalf("Path = %q, want %q", mounts[0].Path, tc.wantPath)
					}
				})
			}
		})
	}
}
