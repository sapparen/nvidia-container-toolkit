package modifier

import (
	"path/filepath"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	config "github.com/NVIDIA/nvidia-container-toolkit/api/config/v1"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/config/image"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/devices"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/lookup/root"
	"github.com/NVIDIA/nvidia-container-toolkit/internal/test"
)

func TestResearchUnprivilegedImageIMEXJITCDIInjection(t *testing.T) {
	defer devices.SetAllForTest()()

	logger, _ := testlog.NewNullLogger()
	moduleRoot, err := test.GetModuleRoot()
	require.NoError(t, err)
	hostRoot := filepath.Join(moduleRoot, "testdata", "lookup", "rootfs-1")

	cfg, err := config.GetDefault()
	require.NoError(t, err)
	require.True(t, cfg.AcceptEnvvarUnprivileged)
	require.False(t, cfg.Features.IgnoreImexChannelRequests.IsEnabled())

	incoming := &specs.Spec{
		Process: &specs.Process{
			Env: []string{
				"NVIDIA_VISIBLE_DEVICES=none",
				"NVIDIA_IMEX_CHANNELS=0",
			},
		},
	}
	img, err := image.NewCUDAImageFromSpec(
		incoming,
		image.WithAcceptEnvvarUnprivileged(cfg.AcceptEnvvarUnprivileged),
		image.WithIgnoreImexChannelRequests(cfg.Features.IgnoreImexChannelRequests.IsEnabled()),
	)
	require.NoError(t, err)
	require.False(t, img.IsPrivileged())
	require.Equal(t, []string{"0"}, img.ImexChannelRequests())
	require.Equal(t, []string{"mode=imex,id=0"}, imexDevices(img).DeviceRequests())

	f := createFactory(
		WithLogger(logger),
		WithConfig(cfg),
		WithDriver(root.New(
			root.WithLogger(logger),
			root.WithDriverRoot(hostRoot),
			root.WithDevRoot(hostRoot),
		)),
		WithImage(&img),
	)

	m, err := f.newJitCDIModifier(nil)
	require.NoError(t, err)
	require.NotNil(t, m)

	outgoing := &specs.Spec{Process: &specs.Process{Env: incoming.Process.Env}}
	require.NoError(t, m.Modify(outgoing))
	require.NotNil(t, outgoing.Linux)
	require.Len(t, outgoing.Linux.Devices, 1)
	require.Equal(t, "/dev/nvidia-caps-imex-channels/channel0", outgoing.Linux.Devices[0].Path)
	require.NotNil(t, outgoing.Linux.Resources)
	require.Len(t, outgoing.Linux.Resources.Devices, 1)
	require.True(t, outgoing.Linux.Resources.Devices[0].Allow)
}

func TestResearchIgnoreIMEXFeatureBlocksImageRequest(t *testing.T) {
	img, err := image.NewCUDAImageFromSpec(
		&specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_IMEX_CHANNELS=0"}}},
		image.WithAcceptEnvvarUnprivileged(true),
		image.WithIgnoreImexChannelRequests(true),
	)
	require.NoError(t, err)
	require.False(t, img.IsPrivileged())
	require.Empty(t, img.ImexChannelRequests())
	require.Empty(t, imexDevices(img).DeviceRequests())
}

func TestResearchUnprivilegedImageFeatureGatedJITCDIInjection(t *testing.T) {
	defer devices.SetAllForTest()()

	logger, _ := testlog.NewNullLogger()
	moduleRoot, err := test.GetModuleRoot()
	require.NoError(t, err)
	hostRoot := filepath.Join(moduleRoot, "testdata", "lookup", "rootfs-1")

	cfg, err := config.GetDefault()
	require.NoError(t, err)
	require.True(t, cfg.AcceptEnvvarUnprivileged)

	incoming := &specs.Spec{
		Process: &specs.Process{
			Env: []string{
				"NVIDIA_VISIBLE_DEVICES=0",
				"NVIDIA_GDS=enabled",
				"NVIDIA_MOFED=enabled",
				"NVIDIA_GDRCOPY=enabled",
			},
		},
	}
	img, err := image.NewCUDAImageFromSpec(
		incoming,
		image.WithAcceptEnvvarUnprivileged(cfg.AcceptEnvvarUnprivileged),
	)
	require.NoError(t, err)
	require.False(t, img.IsPrivileged())
	require.Equal(t, []string{"0"}, img.VisibleDevices())
	require.Equal(
		t,
		[]string{"mode=gds", "mode=mofed", "mode=gdrcopy"},
		gatedDevices(img).DeviceRequests(),
	)

	f := createFactory(
		WithLogger(logger),
		WithConfig(cfg),
		WithDriver(root.New(
			root.WithLogger(logger),
			root.WithDriverRoot(hostRoot),
			root.WithDevRoot(hostRoot),
		)),
		WithImage(&img),
	)

	m, err := f.newJitCDIModifier(nil)
	require.NoError(t, err)
	require.NotNil(t, m)

	outgoing := &specs.Spec{Process: &specs.Process{Env: incoming.Process.Env}}
	require.NoError(t, m.Modify(outgoing))
	require.NotNil(t, outgoing.Linux)
	require.NotNil(t, outgoing.Linux.Resources)

	devicePaths := make(map[string]bool)
	for _, device := range outgoing.Linux.Devices {
		devicePaths[device.Path] = true
	}
	for _, expected := range []string{
		"/dev/nvidia-fs0",
		"/dev/infiniband/uverbs0",
		"/dev/infiniband/rdma_cm",
		"/dev/gdrdrv",
	} {
		require.Truef(t, devicePaths[expected], "missing injected device %s", expected)
	}
	require.Len(t, outgoing.Linux.Resources.Devices, 4)
	for _, rule := range outgoing.Linux.Resources.Devices {
		require.True(t, rule.Allow)
	}

	mounts := make(map[string]specs.Mount)
	for _, mount := range outgoing.Mounts {
		mounts[mount.Destination] = mount
	}
	for _, expected := range []string{"/run/udev", "/etc/cufile.json"} {
		mount, ok := mounts[expected]
		require.Truef(t, ok, "missing injected mount %s", expected)
		require.Contains(t, mount.Options, "ro")
		require.Contains(t, mount.Options, "nosuid")
		require.Contains(t, mount.Options, "nodev")
	}
}
