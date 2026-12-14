// Package credmint mints the reusable 16-byte FairPlay account credential by
// orchestrating prebuilt native programs on a jailbroken device over SSH, as
// root or as a login that can sudo.
// It is a one-time step; the cached credential then decrypts every app for
// that Apple account offline. Port of credential-retrieval/retrieve.py.
package credmint

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/londek/ipadecrypt/internal/config"
	"howett.net/plist"
)

const (
	credentialSize = 16

	// sidoPath is the FairPlay file arcade-capture.ios looks for in fairplayd's
	// IOKit calls. Mirrors retrieve.py SIDO_PATH.
	sidoPath = "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sido"
)

// ErrNoArcadeApp reports that the device has no Apple Arcade app from the
// account installed, so its Arcade credential can't be minted.
var ErrNoArcadeApp = errors.New("no installed Apple Arcade app has a supported license for this Apple ID")

// Mint connects to the jailbroken device described by dev, runs the FairPlay
// credential retriever, and returns a 16-byte account credential: the regular
// one, or with arcade the one that decrypts Apple Arcade apps. The device must
// be signed into the same Apple account and have at least one owned App Store
// app (with arcade, an Arcade app) installed.
func Mint(ctx context.Context, dev config.Device, dsid string, arcade bool) ([]byte, error) {
	files, err := bundleFiles()
	if err != nil {
		return nil, err
	}

	d, err := dial(ctx, dev)
	if err != nil {
		return nil, err
	}

	defer d.cleanup()

	if err := d.setup(); err != nil {
		return nil, err
	}

	for _, f := range files {
		if _, err := d.writeFile(f.name, f.data, f.executable); err != nil {
			return nil, fmt.Errorf("push %s: %w", f.name, err)
		}
	}

	if err := d.prepareFreya(); err != nil {
		return nil, err
	}

	program, err := d.path("credential.ios")
	if err != nil {
		return nil, err
	}

	if err := verifyDevice(d, program, dev.UDID); err != nil {
		return nil, err
	}

	var accountFilter []byte

	if dsid != "" {
		if v, err := strconv.ParseUint(dsid, 10, 64); err == nil {
			accountFilter = make([]byte, 4)
			binary.BigEndian.PutUint32(accountFilter, uint32(v))
		}
	}

	installedApp, executable, installedSinf, err := triggerApp(d, accountFilter, arcade)
	if err != nil {
		return nil, err
	}

	if err := validLicense(installedSinf); err != nil {
		return nil, fmt.Errorf("installed license: %w", err)
	}

	var daemonImage []byte

	if arcade {
		daemonImage, err = fairplaydImage(d)
		if err != nil {
			return nil, err
		}
	}

	licensePath, err := d.writeFile("license.sinf", installedSinf, false)
	if err != nil {
		return nil, err
	}

	installedExecutable := installedApp + "/" + executable
	stopRemote(d, installedExecutable)

	if _, err := d.run("cp -R "+shellQuote(installedApp)+" "+shellQuote(d.triggerDir), nil); err != nil {
		return nil, fmt.Errorf("stage trigger app: %w", err)
	}

	uniqueExecutable := d.triggerDir + "/" + path.Base(installedApp) + "/" + executable

	triggerProgram, err := d.path("trigger.ios")
	if err != nil {
		return nil, err
	}

	newPID, err := restartFairplayd(d)
	if err != nil {
		return nil, err
	}

	var credential []byte

	if arcade {
		credential, err = captureArcadeCredential(d, newPID, triggerProgram, uniqueExecutable, installedExecutable, installedSinf, daemonImage)
	} else {
		credential, err = retrieveCredential(d, program, newPID, licensePath, triggerProgram, uniqueExecutable, installedExecutable)
	}

	if err != nil {
		return nil, err
	}

	if len(credential) != credentialSize {
		return nil, fmt.Errorf("device returned a %d-byte credential, expected %d", len(credential), credentialSize)
	}

	return credential, nil
}

// retrieveCredential observes fairplayd's uid-layer while the trigger app
// launches, then derives the regular credential from it on the device.
func retrieveCredential(d *sshDevice, program string, pid int, licensePath, triggerProgram, executable, installedExecutable string) ([]byte, error) {
	uidLayerPath, err := d.path("uid-layer.bin")
	if err != nil {
		return nil, err
	}

	if err := observeUIDLayer(d, program, pid, uidLayerPath, triggerProgram, executable, installedExecutable, ""); err != nil {
		return nil, err
	}

	credentialPath, err := d.path("credential.bin")
	if err != nil {
		return nil, err
	}

	retrieve := strings.Join([]string{
		d.credentialCommand(program), "retrieve",
		shellQuote(licensePath), shellQuote(uidLayerPath), shellQuote(credentialPath),
	}, " ")
	if _, err := d.run(retrieve, nil); err != nil {
		return nil, fmt.Errorf("retrieve credential: %w", err)
	}

	return d.readFile(credentialPath)
}

// captureArcadeCredential snapshots the FairPlay buffers fairplayd writes
// while the Arcade trigger app launches, then recovers the Arcade credential
// from them on the host.
func captureArcadeCredential(d *sshDevice, pid int, triggerProgram, executable, installedExecutable string, sinf, daemonImage []byte) ([]byte, error) {
	program, err := d.path("arcade-capture.ios")
	if err != nil {
		return nil, err
	}

	prefix, err := d.path("arcade")
	if err != nil {
		return nil, err
	}

	if err := observeUIDLayer(d, program, pid, prefix, triggerProgram, executable, installedExecutable, sidoPath); err != nil {
		return nil, err
	}

	blocks := make([][]byte, 3)

	for i := range blocks {
		blocks[i], err = d.readFile(prefix + ".block" + strconv.Itoa(i+1))
		if err != nil {
			return nil, err
		}
	}

	return arcadeCredential(blocks, sinf, daemonImage)
}

func verifyDevice(d *sshDevice, program, udid string) error {
	actualPath, err := d.path("device-udid.bin")
	if err != nil {
		return err
	}

	if _, err := d.run(d.credentialCommand(program)+" device-udid "+shellQuote(actualPath), nil); err != nil {
		return fmt.Errorf("read device identity: %w", err)
	}

	if udid == "" {
		return nil
	}

	want, err := fairplayDeviceID(udid)
	if err != nil {
		return err
	}

	got, err := d.readFile(actualPath)
	if err != nil {
		return err
	}

	if !bytes.Equal(got, want) {
		return errors.New("the SSH connection is pointed at a different device than the configured UDID")
	}

	return nil
}

// triggerApp finds the first installed App Store app with a supported license
// and returns its bundle path, main executable name, and license bytes.
// accountFilter, when set, is the SINF "user" atom (the low 32 bits of the
// account DSID) a license must carry; arcade picks an Apple Arcade license
// (SINF "key " atom starting with 4) instead of a regular one, as each needs
// its own minting path. Mirrors retrieve.py trigger_app.
func triggerApp(d *sshDevice, accountFilter []byte, arcade bool) (bundle, executable string, sinf []byte, err error) {
	// find exits 1 when an app's folder vanishes or can't be read mid-walk
	// (e.g. an app updating), yet still lists every other license. Any one
	// usable license will do, so only an empty listing is a failure.
	listing, err := d.run("find /var/containers/Bundle/Application -type f -path '*/SC_Info/*.sinf' -print0", nil)
	if err != nil && len(listing) == 0 {
		return "", "", nil, fmt.Errorf("scan installed apps: %w", err)
	}

	var paths [][]byte

	for _, p := range bytes.Split(listing, []byte{0}) {
		if len(p) == 0 || bytes.HasSuffix(p, []byte(".v4.sinf")) {
			continue
		}

		paths = append(paths, p)
	}

	sort.Slice(paths, func(i, j int) bool { return bytes.Compare(paths[i], paths[j]) < 0 })

	var (
		fallbackBundle, fallbackExec string
		fallbackSinf                 []byte
	)

	for _, raw := range paths {
		sinfPath := string(raw)
		appBundle := path.Dir(path.Dir(sinfPath))

		if !strings.HasSuffix(appBundle, ".app") {
			continue
		}

		installedSinf, err := d.readFile(sinfPath)
		if err != nil || len(installedSinf) > maxSinfBytes || !supportedSinf(installedSinf) {
			continue
		}

		if len(accountFilter) == 4 {
			user, err := sinfField(installedSinf, "user")
			if err != nil || !bytes.Equal(user, accountFilter) {
				continue
			}
		}

		if key, _ := sinfField(installedSinf, "key "); (key[0] == 4) != arcade {
			continue
		}

		infoData, err := d.readFile(appBundle + "/Info.plist")
		if err != nil {
			continue
		}

		var info map[string]any
		if _, err := plist.Unmarshal(infoData, &info); err != nil {
			continue
		}

		exec, ok := info["CFBundleExecutable"].(string)
		if !ok || exec == "" || exec == "." || exec == ".." || strings.Contains(exec, "/") {
			continue
		}

		if strings.Contains(exec, " ") {
			if fallbackBundle == "" {
				fallbackBundle = appBundle
				fallbackExec = exec
				fallbackSinf = installedSinf
			}

			continue
		}

		return appBundle, exec, installedSinf, nil
	}

	if fallbackBundle != "" {
		return fallbackBundle, fallbackExec, fallbackSinf, nil
	}

	if arcade {
		return "", "", nil, ErrNoArcadeApp
	}

	if len(accountFilter) == 4 {
		return "", "", nil, errors.New("no installed App Store app has a supported license for this Apple ID; please install an app from the App Store using this Apple ID and retry")
	}

	return "", "", nil, errors.New("no installed App Store app has a supported license; install an app bought with this Apple ID and retry")
}

// fairplaydProcess returns the pid and executable path of the one running
// fairplayd (any fairplayd.* variant). Mirrors retrieve.py fairplayd_process.
func fairplaydProcess(d *sshDevice) (int, string, error) {
	listing, err := d.processes()
	if err != nil {
		return 0, "", err
	}

	var (
		pids  []int
		comms []string
	)

	for _, line := range strings.Split(string(listing), "\n") {
		pid, comm, ok := splitProcessLine(line)
		if ok && strings.SplitN(path.Base(comm), ".", 2)[0] == "fairplayd" {
			pids = append(pids, pid)
			comms = append(comms, comm)
		}
	}

	if len(pids) != 1 {
		return 0, "", fmt.Errorf("expected one fairplayd process, found %d", len(pids))
	}

	return pids[0], comms[0], nil
}

func fairplaydPID(d *sshDevice) (int, error) {
	pid, _, err := fairplaydProcess(d)
	return pid, err
}

// fairplaydImage reads the running fairplayd executable, which holds the
// tables the Arcade credential search needs. Mirrors retrieve.py
// fairplayd_image.
func fairplaydImage(d *sshDevice) ([]byte, error) {
	_, comm, err := fairplaydProcess(d)
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(comm, "/") {
		comm = "/usr/sbin/" + path.Base(comm)
	}

	image, err := d.readFile(comm)
	tried := comm

	// Rootfs-style jailbreaks: the SSH session's / is not the system root.
	if err != nil && !strings.HasPrefix(comm, "/rootfs/") {
		tried += ", /rootfs" + comm
		image, err = d.readFile("/rootfs" + comm)
	}

	if err != nil {
		return nil, fmt.Errorf("read fairplayd: %w (tried %s)", err, tried)
	}

	return image, nil
}

func restartFairplayd(d *sshDevice) (int, error) {
	previous, err := fairplaydPID(d)
	if err != nil {
		return 0, err
	}

	if _, err := d.run("kill -TERM "+strconv.Itoa(previous), nil); err != nil {
		return 0, fmt.Errorf("restart fairplayd: %w", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		current, err := fairplaydPID(d)
		if err != nil {
			current = previous
		}

		if current != previous {
			return current, nil
		}

		time.Sleep(100 * time.Millisecond)
	}

	return 0, errors.New("fairplayd did not restart")
}

func remotePIDs(d *sshDevice, executable string) []int {
	listing, err := d.processes()
	if err != nil {
		return nil
	}

	var out []int

	for _, line := range strings.Split(string(listing), "\n") {
		pid, comm, ok := splitProcessLine(line)
		if ok && comm == executable {
			out = append(out, pid)
		}
	}

	return out
}

func stopRemote(d *sshDevice, executable string) {
	for _, pid := range remotePIDs(d, executable) {
		d.run("kill -TERM "+strconv.Itoa(pid), nil)
	}
}

// observeUIDLayer starts the observer, fires the trigger once it is ready,
// and waits for the observer to capture the uid-layer. With sido set the
// observer is arcade-capture.ios, which writes the Arcade buffer snapshots to
// output.block1-3 instead. Mirrors retrieve.py observe_uid_layer, including the
// exit-code-3 direct-launch fallback.
func observeUIDLayer(d *sshDevice, program string, pid int, output, triggerProgram, executable, installedExecutable, sido string) (err error) {
	args := []string{"observe-uid-layer", strconv.Itoa(pid), shellQuote(output), "90"}
	if sido != "" {
		args = []string{strconv.Itoa(pid), shellQuote(sido), shellQuote(output), "90"}
	}

	command := d.credentialCommand(program) + " " + strings.Join(args, " ")

	observer, err := d.start(command, "observing FairPlay ")
	if err != nil {
		return err
	}

	var direct *remoteCmd

	defer func() {
		stopRemote(d, triggerProgram)
		stopRemote(d, installedExecutable)

		if direct != nil {
			stopRemote(d, executable)
			direct.stop()
		}

		if observer.running() {
			stopRemote(d, program)
			observer.wait(10 * time.Second)
		}
	}()

	if err := observer.waitReady(15 * time.Second); err != nil {
		return fmt.Errorf("FairPlay observer: %w", err)
	}

	triggerCommand := shellQuote(triggerProgram) + " " + shellQuote(executable)

	_, triggerErr, code, err := d.runCode(triggerCommand, 15*time.Second)
	if err != nil {
		return fmt.Errorf("FairPlay trigger: %w", err)
	}

	if code != 0 {
		if code != 3 {
			return fmt.Errorf("FairPlay trigger failed (exit %d): %s", code, strings.TrimSpace(string(triggerErr)))
		}

		direct, err = d.start(shellQuote(executable), "")
		if err != nil {
			return fmt.Errorf("direct launch: %w", err)
		}
	}

	if err := observer.wait(100 * time.Second); err != nil {
		return fmt.Errorf("FairPlay observation failed: %w", err)
	}

	return nil
}

func splitProcessLine(line string) (pid int, comm string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return 0, "", false
	}

	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, "", false
	}

	// comm may contain spaces; rejoin everything after the pid.
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), fields[0]))

	return pid, rest, true
}
