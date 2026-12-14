//go:build linux

package discover

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func findResearchMPSMount(t *testing.T, mounts []Mount) Mount {
	t.Helper()
	for _, m := range mounts {
		if m.Path == "/tmp/nvidia-mps" {
			return m
		}
	}
	t.Fatalf("no /tmp/nvidia-mps mount in %#v", mounts)
	return Mount{}
}

func requireNoResearchMPSMount(t *testing.T, mounts []Mount) {
	t.Helper()
	for _, m := range mounts {
		require.NotEqual(t, "/tmp/nvidia-mps", m.Path)
	}
}

func TestResearchIPCRegularFileIsAcceptedAsWritableMount(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	root := t.TempDir()
	path := filepath.Join(root, "tmp", "nvidia-mps")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o1777))
	require.NoError(t, os.WriteFile(path, []byte("attacker-controlled placeholder\n"), 0o600))

	d, err := NewIPCDiscoverer(logger, root)
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)

	m := findResearchMPSMount(t, mounts)
	require.Equal(t, path, m.HostPath)
	require.Equal(t, "/tmp/nvidia-mps", m.Path)
	require.ElementsMatch(t, []string{"nosuid", "nodev", "rbind", "rprivate", "noexec"}, m.Options)
	require.NotContains(t, m.Options, "ro", "the emitted IPC bind is writable")
	t.Logf("accepted regular file as writable CDI mount: host=%s container=%s options=%v", m.HostPath, m.Path, m.Options)
}

func TestResearchIPCPathCanChangeFromFileToDirectoryAfterDiscovery(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	root := t.TempDir()
	path := filepath.Join(root, "tmp", "nvidia-mps")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o1777))
	require.NoError(t, os.WriteFile(path, []byte("placeholder\n"), 0o600))

	d, err := NewIPCDiscoverer(logger, root)
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	m := findResearchMPSMount(t, mounts)
	require.Equal(t, path, m.HostPath)

	// The generated edit stores only the pathname. Replacing the accepted file
	// after discovery changes what a later OCI/CDI consumer resolves and mounts.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))
	info, err := os.Stat(m.HostPath)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.NotContains(t, m.Options, "ro")
	t.Logf("post-discovery type swap resolved the preserved host path as a directory: %s", m.HostPath)
}

func TestResearchIPCRealDirectoryIsRejectedControl(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	root := t.TempDir()
	dir := filepath.Join(root, "tmp", "nvidia-mps")
	require.NoError(t, os.MkdirAll(dir, 0o777))

	d, err := NewIPCDiscoverer(logger, root)
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	requireNoResearchMPSMount(t, mounts)
}

func TestResearchIPCBrokenSymlinkIsRejectedControl(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o1777))
	require.NoError(t, os.Symlink("/definitely/missing/research-target", filepath.Join(root, "tmp", "nvidia-mps")))

	d, err := NewIPCDiscoverer(logger, root)
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	requireNoResearchMPSMount(t, mounts)
}

func TestResearchPreparedHostRegularFileDiscovery(t *testing.T) {
	if os.Getenv("NVCT_RESEARCH_HOST_FILE") != "1" {
		t.Skip("requires the isolated workflow preparation step")
	}

	path := "/tmp/nvidia-mps"
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.NotEqual(t, uint32(0), stat.Uid, "the accepted placeholder must be owned by the unprivileged workflow user")

	logger, _ := testlog.NewNullLogger()
	d, err := NewIPCDiscoverer(logger, "/")
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	m := findResearchMPSMount(t, mounts)
	require.Equal(t, path, m.HostPath)
	require.Equal(t, "/tmp/nvidia-mps", m.Path)
	require.NotContains(t, m.Options, "ro")
	t.Logf("exact v1.20.2 source accepted uid=%d regular file and emitted writable mount options=%v", stat.Uid, m.Options)
}

func TestResearchPreparedHostSymlinkRejectedByProtectedSymlinks(t *testing.T) {
	if os.Getenv("NVCT_RESEARCH_HOST_SYMLINK") != "1" {
		t.Skip("requires the isolated protected-symlink control")
	}

	path := "/tmp/nvidia-mps"
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.NotEqual(t, uint32(0), stat.Uid)

	_, err = os.Stat(path)
	require.Error(t, err, "standard protected_symlinks policy should block root from following an unprivileged link in sticky /tmp")

	logger, _ := testlog.NewNullLogger()
	d, err := NewIPCDiscoverer(logger, "/")
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	requireNoResearchMPSMount(t, mounts)
	t.Logf("protected-symlink control rejected uid=%d symlink: %v", stat.Uid, err)
}
