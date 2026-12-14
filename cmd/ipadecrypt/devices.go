package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/londek/ipadecrypt/internal/config"
	"github.com/londek/ipadecrypt/internal/discover"
	"github.com/londek/ipadecrypt/internal/tui"
	"github.com/spf13/cobra"
)

const (
	deviceProbeTimeout = 4 * time.Second
	deviceScanTimeout  = 20 * time.Second
)

func devicePort(d config.Device) int {
	if d.Port != 0 {
		return d.Port
	}

	return 22
}

// ensureDeviceReachable checks the configured network device answers before a
// step that needs it, instead of waiting out a long SSH timeout. The device is
// recognised by its SSH host key (saved the first time it answers), so when
// its address changes it is found again on the local network and the config
// is updated. Only a host with the saved key is ever switched to, and no
// credential is sent while looking. With interactive set, an unreachable
// device can be corrected by typing its address.
//
// It reports a problem itself and returns false when the step can't go on.
func ensureDeviceReachable(cfg *config.Config, interactive bool) bool {
	d := &cfg.Device
	if d.USB || d.Host == "" {
		return true
	}

	ctx := context.Background()

	for {
		addr := net.JoinHostPort(d.Host, strconv.Itoa(devicePort(*d)))

		live := tui.NewLive()
		live.Spin("checking the device at %s", addr)

		fp, _, probeErr := discover.ProbeHostKey(ctx, addr, deviceProbeTimeout)

		if probeErr == nil && (d.HostKey == "" || d.HostKey == fp) {
			live.OK("device answered at %s", addr)

			if d.HostKey == "" {
				d.HostKey = fp
				saveConfigQuietly(cfg)
			}

			return true
		}

		if probeErr != nil {
			live.Fail("no answer from %s", addr)
		} else {
			live.Fail("%s answered with a different SSH host key", addr)
		}

		hosts := scanForDevice(ctx, *d)

		if d.HostKey != "" {
			for _, h := range hosts {
				if h.Fingerprint == d.HostKey && h.Addr != d.Host {
					tui.OK("found your device at %s (was %s); saved the new address", h.Addr, d.Host)

					d.Host = h.Addr
					saveConfigQuietly(cfg)

					return true
				}
			}
		}

		// The configured host answers but isn't the device seen before, and
		// it isn't anywhere else either: most likely the same device with a
		// regenerated key (OpenSSH reinstalled, jailbreak redone). Carry on
		// as before this check existed, and remember the new key.
		if probeErr == nil {
			tui.Warn("assuming %s is still your device (its SSH host key changed, e.g. after reinstalling OpenSSH)", d.Host)

			d.HostKey = fp
			saveConfigQuietly(cfg)

			return true
		}

		reportSSHHosts(hosts)

		if !interactive {
			tui.Info("make sure the device is awake and on this network, then fix its address with `ipadecrypt bootstrap` or `ipadecrypt gui`")
			return false
		}

		host, err := tui.PromptDefault("device IP/host (Enter to keep "+d.Host+")", d.Host)
		if err != nil || strings.TrimSpace(host) == d.Host {
			return false
		}

		d.Host = strings.TrimSpace(host)
		d.HostKey = ""
		saveConfigQuietly(cfg)
	}
}

func scanForDevice(ctx context.Context, d config.Device) []discover.SSHHost {
	ctx, cancel := context.WithTimeout(ctx, deviceScanTimeout)
	defer cancel()

	live := tui.NewLive()
	live.Spin("looking for SSH servers on the local network")

	hosts, _, err := discover.ScanSSH(ctx, devicePort(d))
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		live.Fail("network scan failed: %v", err)
		return nil
	}

	live.Stop()

	return hosts
}

func reportSSHHosts(hosts []discover.SSHHost) {
	if len(hosts) == 0 {
		tui.Info("no SSH server answered on the local network")
		return
	}

	tui.Info("SSH servers on the local network (one of these may be the device):")

	for _, h := range hosts {
		tui.Bullet("%s", describeSSHHost(h))
	}
}

func describeSSHHost(h discover.SSHHost) string {
	s := h.Addr
	if h.Name != "" {
		s += " (" + h.Name + ")"
	}

	if h.Banner != "" {
		s += "  " + h.Banner
	}

	return s
}

func saveConfigQuietly(cfg *config.Config) {
	if err := cfg.Save(); err != nil {
		tui.Warn("save config: %v", err)
	}
}

// devicesHandler lists what ipadecrypt can see: iOS devices on USB and SSH
// servers on the local network, marking the configured device.
func devicesHandler(cmd *cobra.Command, _ []string) {
	cfg, _, err := loadConfigOrDefault(rootDirOverride)
	if err != nil {
		tui.Err("%v", err)
		return
	}

	ctx := cmd.Context()

	tui.Heading("USB")

	usb, err := discover.USBDevices(ctx)

	switch {
	case errors.Is(err, discover.ErrNoLibimobiledevice):
		tui.Info("libimobiledevice isn't installed; USB devices can't be listed")
	case err != nil:
		tui.Warn("list USB devices: %v", err)
	case len(usb) == 0:
		tui.Info("no iOS device attached")
	}

	for _, u := range usb {
		mark := ""
		if cfg.Device.USB && cfg.Device.UDID == u.UDID {
			mark = "  [configured]"
		}

		tui.Item("%s%s", describeUSBDevice(u), mark)
	}

	tui.Spacer()
	tui.Heading("Network (SSH on port %d)", devicePort(cfg.Device))

	scanCtx, cancel := context.WithTimeout(ctx, deviceScanTimeout)
	defer cancel()

	live := tui.NewLive()
	live.Spin("scanning the local network")

	hosts, subnets, err := discover.ScanSSH(scanCtx, devicePort(cfg.Device))
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		live.Fail("scan failed: %v", err)
		return
	}

	scanned := make([]string, len(subnets))
	for i, s := range subnets {
		scanned[i] = s.String()
	}

	live.OK("scanned %s", strings.Join(scanned, ", "))

	if len(hosts) == 0 {
		tui.Info("no SSH server answered")
	}

	for _, h := range hosts {
		mark := ""
		if cfg.Device.HostKey != "" && h.Fingerprint == cfg.Device.HostKey {
			mark = "  [your device]"
		} else if !cfg.Device.USB && h.Addr == cfg.Device.Host {
			mark = "  [configured]"
		}

		tui.Item("%s%s", describeSSHHost(h), mark)
	}
}

func describeUSBDevice(u discover.USBDevice) string {
	parts := []string{}
	if u.Name != "" {
		parts = append(parts, u.Name)
	}

	if u.Model != "" {
		parts = append(parts, u.Model)
	}

	if u.OSVersion != "" {
		parts = append(parts, "iOS "+u.OSVersion)
	}

	return fmt.Sprintf("%s  %s", strings.Join(parts, ", "), u.UDID)
}
