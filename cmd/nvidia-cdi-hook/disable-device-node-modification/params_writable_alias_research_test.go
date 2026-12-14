//go:build linux

package disabledevicenodemodification

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	disabledParams = "ModifyDeviceFiles: 0\n"
	enabledParams  = "ModifyDeviceFiles: 1\n"
)

func setupResearchRoot(t *testing.T) (rootfs string, root *os.Root, target string) {
	t.Helper()
	rootfs = t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(rootfs, "proc/driver/nvidia"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(rootfs, "run"), 0o755))
	target = filepath.Join(rootfs, "proc/driver/nvidia/params")
	require.NoError(t, os.WriteFile(target, []byte("host-original\n"), 0o444))

	var err error
	root, err = os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return rootfs, root, target
}

func locateResearchSource(t *testing.T, rootfs string) (scratchDir, source string) {
	t.Helper()
	parent := filepath.Join(rootfs, "run/nvidia-ctk-hook")
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.True(t, entries[0].IsDir())
	scratchDir = filepath.Join(parent, entries[0].Name())
	source = filepath.Join(scratchDir, "nvct-params")
	return scratchDir, source
}

func detachResearchMounts(target, scratchDir string) {
	_ = unix.Unmount(target, unix.MNT_DETACH)
	_ = unix.Unmount(scratchDir, unix.MNT_DETACH)
}

func TestResearchWritableAliasCanReenableDeviceFileModification(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount validation requires root in an isolated mount namespace")
	}

	rootfs, root, target := setupResearchRoot(t)
	require.NoError(t, createParamsFileInContainer(root, []byte(disabledParams)))

	scratchDir, source := locateResearchSource(t, rootfs)
	t.Cleanup(func() { detachResearchMounts(target, scratchDir) })

	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, disabledParams, string(got))

	// Control: the intended /proc-facing bind mount is read-only.
	err = os.WriteFile(target, []byte(enabledParams), 0o644)
	require.Error(t, err)
	require.True(t, errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM), "unexpected target-write error: %v", err)

	// Positive: the exact same inode remains reachable through the writable
	// scratch tmpfs. Container root can chmod and rewrite that alias.
	require.NoError(t, os.Chmod(source, 0o644))
	require.NoError(t, os.WriteFile(source, []byte(enabledParams), 0o644))

	got, err = os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, enabledParams, string(got))

	var sourceStat, targetStat unix.Stat_t
	require.NoError(t, unix.Stat(source, &sourceStat))
	require.NoError(t, unix.Stat(target, &targetStat))
	require.Equal(t, sourceStat.Ino, targetStat.Ino, "source alias and protected target must reference the same inode")

	t.Logf("RESEARCH_RESULT released_v1_20_2=true target_direct_write_blocked=true scratch_alias_write=true protected_view_after_alias_write=%q same_inode=true", string(got))

	// Intervention control matching the later hardening: remount the whole
	// scratch tmpfs read-only. The alternate alias can then no longer mutate the
	// protected view.
	require.NoError(t, unix.Mount("", scratchDir, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
	err = os.WriteFile(source, []byte(disabledParams), 0o644)
	require.Error(t, err)
	require.True(t, errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM), "unexpected hardened-control error: %v", err)

	got, err = os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, enabledParams, string(got))
	t.Logf("RESEARCH_CONTROL scratch_tmpfs_readonly=true scratch_alias_write_blocked=true protected_view_unchanged=%q", string(got))
}
