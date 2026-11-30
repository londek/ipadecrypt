package discover

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestProbeHostKeySendsNoCredentials runs a real SSH server and checks the
// probe reports its host key and banner without ever reaching authentication.
func TestProbeHostKeySendsNoCredentials(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	var authAttempts atomic.Int32

	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.9 test",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			return nil, nil
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			return nil, nil
		},
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})

	go func() {
		defer close(done)

		conn, err := ln.Accept()
		if err != nil {
			return
		}

		defer conn.Close()

		ssh.NewServerConn(conn, cfg) // fails once the client hangs up
	}()

	fp, banner, err := ProbeHostKey(context.Background(), ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}

	<-done

	if want := ssh.FingerprintSHA256(signer.PublicKey()); fp != want {
		t.Errorf("fingerprint = %q, want %q", fp, want)
	}

	if banner != "SSH-2.0-OpenSSH_9.9 test" {
		t.Errorf("banner = %q", banner)
	}

	if n := authAttempts.Load(); n != 0 {
		t.Errorf("server saw %d authentication attempt(s), want 0", n)
	}
}

func TestProbeHostKeyClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().String()
	ln.Close()

	if _, _, err := ProbeHostKey(context.Background(), addr, time.Second); err == nil {
		t.Fatal("probe of a closed port succeeded")
	}
}

func TestPrivateSubnets(t *testing.T) {
	addrs := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.129/24"),
		netip.MustParsePrefix("192.168.1.200/24"), // same subnet, second address
		netip.MustParsePrefix("10.20.30.40/16"),   // capped to the /22 around it
		netip.MustParsePrefix("8.8.8.8/24"),       // public
		netip.MustParsePrefix("127.0.0.1/8"),      // loopback isn't private
		netip.MustParsePrefix("fe80::1/64"),       // IPv6
		netip.MustParsePrefix("172.16.0.5/32"),    // single address
	}

	subnets, self := privateSubnets(addrs)

	wantSubnets := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("10.20.28.0/22"),
	}
	if !slices.Equal(subnets, wantSubnets) {
		t.Errorf("subnets = %v, want %v", subnets, wantSubnets)
	}

	wantSelf := []netip.Addr{
		netip.MustParseAddr("192.168.1.129"),
		netip.MustParseAddr("192.168.1.200"),
		netip.MustParseAddr("10.20.30.40"),
	}
	if !slices.Equal(self, wantSelf) {
		t.Errorf("self = %v, want %v", self, wantSelf)
	}
}

func TestHostsIn(t *testing.T) {
	self := netip.MustParseAddr("192.168.1.2")

	hosts := hostsIn(netip.MustParsePrefix("192.168.1.0/29"), []netip.Addr{self})

	want := []netip.Addr{
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("192.168.1.3"),
		netip.MustParseAddr("192.168.1.4"),
		netip.MustParseAddr("192.168.1.5"),
		netip.MustParseAddr("192.168.1.6"),
	}
	if !slices.Equal(hosts, want) {
		t.Errorf("hosts = %v, want %v", hosts, want)
	}

	if n := len(hostsIn(netip.MustParsePrefix("10.0.0.0/22"), nil)); n != 1022 {
		t.Errorf("/22 has %d hosts, want 1022", n)
	}
}

func TestParseInfo(t *testing.T) {
	info := parseInfo([]byte("DeviceName: Old129[Pro]\nProductType: iPad7,1\nProductVersion: 17.7.10\nNested:\n Inner: x\n"))

	if info["DeviceName"] != "Old129[Pro]" || info["ProductType"] != "iPad7,1" || info["ProductVersion"] != "17.7.10" {
		t.Errorf("parseInfo = %v", info)
	}

	if _, ok := info[" Inner"]; ok {
		t.Error("nested key parsed as top-level")
	}
}
