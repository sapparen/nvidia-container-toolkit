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

func TestResearchIPCSymlinkToExternalRegularFileIsAcceptedWritable(t *testing.T) {
	logger, _ := testlog.NewNullLogger()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o1777))

	target := filepath.Join(t.TempDir(), "protected-file")
	require.NoError(t, os.WriteFile(target, []byte("BASELINE\n"), 0o600))
	link := filepath.Join(root, "tmp", "nvidia-mps")
	require.NoError(t, os.Symlink(target, link))

	d, err := NewIPCDiscoverer(logger, root)
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)

	m := findResearchMPSMount(t, mounts)
	require.Equal(t, link, m.HostPath, "the unresolved attacker-controlled symlink path is preserved as the host source")
	require.Equal(t, "/tmp/nvidia-mps", m.Path)
	require.ElementsMatch(t, []string{"nosuid", "nodev", "rbind", "rprivate", "noexec"}, m.Options)
	require.NotContains(t, m.Options, "ro", "the emitted IPC bind is writable")

	linfo, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, linfo.Mode()&os.ModeSymlink)
	info, err := os.Stat(link)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular(), "the production os.Stat-based filter follows the symlink")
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
	for _, m := range mounts {
		require.NotEqual(t, "/tmp/nvidia-mps", m.Path, "the default file locator rejects a real directory")
	}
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
	for _, m := range mounts {
		require.NotEqual(t, "/tmp/nvidia-mps", m.Path)
	}
}

func TestResearchPreparedHostSymlinkOwnershipAndDiscovery(t *testing.T) {
	if os.Getenv("NVCT_RESEARCH_HOST_PATH") != "1" {
		t.Skip("requires the isolated workflow preparation step")
	}

	link := "/tmp/nvidia-mps"
	linfo, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, linfo.Mode()&os.ModeSymlink)
	linkStat, ok := linfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.NotEqual(t, uint32(0), linkStat.Uid, "the symlink must be owned by the unprivileged workflow user")

	target, err := filepath.EvalSymlinks(link)
	require.NoError(t, err)
	targetInfo, err := os.Stat(target)
	require.NoError(t, err)
	targetStat, ok := targetInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Equal(t, uint32(0), targetStat.Uid, "the target models a root-owned protected host file")
	require.Equal(t, os.FileMode(0), targetInfo.Mode().Perm()&0o077, "the target is not accessible to the symlink owner")

	logger, _ := testlog.NewNullLogger()
	d, err := NewIPCDiscoverer(logger, "/")
	require.NoError(t, err)
	mounts, err := d.Mounts()
	require.NoError(t, err)
	m := findResearchMPSMount(t, mounts)
	require.Equal(t, link, m.HostPath)
	require.Equal(t, "/tmp/nvidia-mps", m.Path)
	require.NotContains(t, m.Options, "ro")
}
