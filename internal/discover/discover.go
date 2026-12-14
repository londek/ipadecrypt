// Package discover finds the jailbroken device ipadecrypt connects to: SSH
// servers on the local network, identified by their host key, and devices
// attached over USB.
//
// A jailbroken iPhone typically advertises nothing over Bonjour, so the
// network scan looks for open SSH ports instead. It never authenticates: each
// probe stops at the host key, before any user name or credential is sent.
package discover

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// maxPrefixBits caps a sweep at a /22 (1022 hosts); a wider subnet is
	// narrowed to the /22 around this machine's own address.
	maxPrefixBits = 22
	sweepWorkers  = 64
	dialTimeout   = 500 * time.Millisecond
	probeTimeout  = 3 * time.Second
)

var errHostKeySeen = errors.New("host key seen")

// ProbeHostKey connects to addr and runs the SSH handshake only as far as the
// server's host key, returning its SHA256 fingerprint and version banner. The
// key exchange happens before user authentication, so no user name or
// credential ever leaves this machine.
func ProbeHostKey(ctx context.Context, addr string, timeout time.Duration) (fingerprint, banner string, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", err
	}

	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	tee := &teeConn{Conn: conn}

	_, _, _, err = ssh.NewClientConn(tee, addr, &ssh.ClientConfig{
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errHostKeySeen
		},
	})

	banner = tee.banner()

	if fingerprint == "" {
		if err == nil {
			err = errors.New("no host key received")
		}

		return "", banner, fmt.Errorf("ssh handshake: %w", err)
	}

	return fingerprint, banner, nil
}

// teeConn keeps the first bytes the server sends, which start with its
// "SSH-2.0-..." version line.
type teeConn struct {
	net.Conn
	head bytes.Buffer
}

func (c *teeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if room := 256 - c.head.Len(); room > 0 && n > 0 {
		c.head.Write(p[:min(n, room)])
	}

	return n, err
}

func (c *teeConn) banner() string {
	sc := bufio.NewScanner(bytes.NewReader(c.head.Bytes()))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); strings.HasPrefix(line, "SSH-") {
			return line
		}
	}

	return ""
}

// SSHHost is a host on the local network that answered an SSH handshake.
type SSHHost struct {
	Addr        string `json:"addr"`
	Name        string `json:"name,omitempty"` // reverse DNS name, when the router provides one
	Fingerprint string `json:"fingerprint"`
	Banner      string `json:"banner,omitempty"`
}

// Subnets returns the private IPv4 subnets this machine is on (each capped at
// a /22) and its own addresses on them, which a sweep skips.
func Subnets() (subnets []netip.Prefix, self []netip.Addr, err error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}

	var addrs []netip.Prefix

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, a := range ifAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}

			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}

			ones, _ := ipNet.Mask.Size()
			addrs = append(addrs, netip.PrefixFrom(ip.Unmap(), ones))
		}
	}

	subnets, self = privateSubnets(addrs)

	return subnets, self, nil
}

// privateSubnets keeps the private IPv4 interface addresses and returns their
// subnets (deduplicated, capped at /22 around the address) and the addresses.
func privateSubnets(addrs []netip.Prefix) (subnets []netip.Prefix, self []netip.Addr) {
	for _, a := range addrs {
		ip := a.Addr()
		if !ip.Is4() || !ip.IsPrivate() || a.Bits() < 0 || a.Bits() > 30 {
			continue
		}

		self = append(self, ip)

		bits := max(a.Bits(), maxPrefixBits)

		p, err := ip.Prefix(bits)
		if err != nil || slices.Contains(subnets, p) {
			continue
		}

		subnets = append(subnets, p)
	}

	return subnets, self
}

// hostsIn lists the usable addresses of p (no network or broadcast address),
// leaving out skip.
func hostsIn(p netip.Prefix, skip []netip.Addr) []netip.Addr {
	p = p.Masked()

	var hosts []netip.Addr

	for a := p.Addr().Next(); p.Contains(a); a = a.Next() {
		if !p.Contains(a.Next()) {
			break // broadcast
		}

		if !slices.Contains(skip, a) {
			hosts = append(hosts, a)
		}
	}

	return hosts
}

// ScanSSH sweeps this machine's private subnets for SSH servers on port and
// returns those that completed a handshake, in address order. It never
// authenticates to them.
func ScanSSH(ctx context.Context, port int) ([]SSHHost, []netip.Prefix, error) {
	subnets, self, err := Subnets()
	if err != nil {
		return nil, nil, err
	}

	var targets []netip.Addr
	for _, s := range subnets {
		targets = append(targets, hostsIn(s, self)...)
	}

	var (
		mu    sync.Mutex
		found []SSHHost
		wg    sync.WaitGroup
		jobs  = make(chan netip.Addr)
	)

	for range min(sweepWorkers, len(targets)) {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for a := range jobs {
				addr := net.JoinHostPort(a.String(), strconv.Itoa(port))

				// A short connect first: most addresses are empty or
				// closed, and the full probe timeout is for real servers.
				conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
				if err != nil {
					continue
				}

				conn.Close()

				fp, banner, err := ProbeHostKey(ctx, addr, probeTimeout)
				if err != nil {
					continue
				}

				h := SSHHost{Addr: a.String(), Fingerprint: fp, Banner: banner, Name: reverseName(ctx, a)}

				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}()
	}

	for _, a := range targets {
		select {
		case jobs <- a:
		case <-ctx.Done():
		}
	}

	close(jobs)
	wg.Wait()

	slices.SortFunc(found, func(a, b SSHHost) int {
		return netip.MustParseAddr(a.Addr).Compare(netip.MustParseAddr(b.Addr))
	})

	return found, subnets, ctx.Err()
}

func reverseName(ctx context.Context, a netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, a.String())
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}

// USBDevice is an iOS device attached over USB, as libimobiledevice sees it.
// Being listed doesn't mean it is jailbroken or accepts SSH.
type USBDevice struct {
	UDID      string `json:"udid"`
	Name      string `json:"name,omitempty"`
	Model     string `json:"model,omitempty"`
	OSVersion string `json:"osVersion,omitempty"`
}

// ErrNoLibimobiledevice means idevice_id/ideviceinfo aren't on PATH, so USB
// devices can't be listed (USB mode needs libimobiledevice's iproxy anyway).
var ErrNoLibimobiledevice = errors.New("libimobiledevice (idevice_id) is not installed")

// USBDevices lists the iOS devices attached over USB.
func USBDevices(ctx context.Context) ([]USBDevice, error) {
	ideviceID, err := exec.LookPath("idevice_id")
	if err != nil {
		return nil, ErrNoLibimobiledevice
	}

	out, err := exec.CommandContext(ctx, ideviceID, "-l").Output()
	if err != nil {
		return nil, fmt.Errorf("idevice_id: %w", err)
	}

	ideviceinfo, _ := exec.LookPath("ideviceinfo")

	var devices []USBDevice

	for _, udid := range strings.Fields(string(out)) {
		d := USBDevice{UDID: udid}

		if ideviceinfo != "" {
			info, err := exec.CommandContext(ctx, ideviceinfo, "-u", udid).Output()
			if err == nil {
				fields := parseInfo(info)
				d.Name = fields["DeviceName"]
				d.Model = fields["ProductType"]
				d.OSVersion = fields["ProductVersion"]
			}
		}

		devices = append(devices, d)
	}

	return devices, nil
}

// parseInfo reads ideviceinfo's "Key: value" lines.
func parseInfo(b []byte) map[string]string {
	fields := map[string]string{}

	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(k, " ") {
			fields[k] = strings.TrimSpace(v)
		}
	}

	return fields
}
