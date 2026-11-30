package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/londek/ipadecrypt/internal/discover"
	"github.com/londek/ipadecrypt/internal/tui"
	"github.com/spf13/cobra"
)

//go:embed gui.html
var guiPage []byte

var guiNoBrowser bool

// guiJob is one child `ipadecrypt` process run on behalf of the page. Only
// one runs at a time: every command reads and writes the same config.
type guiJob struct {
	mu       sync.Mutex
	title    string
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	out      bytes.Buffer
	running  bool
	exitCode int

	interrupted bool          // a cancel already sent os.Interrupt
	done        chan struct{} // closed once the process has exited
}

func (j *guiJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	return j.out.Write(p)
}

type guiServer struct {
	token string
	host  string // expected Host header, e.g. 127.0.0.1:52341
	exe   string

	mu  sync.Mutex
	job *guiJob
}

func guiHandler(cmd *cobra.Command, _ []string) {
	exe, err := os.Executable()
	if err != nil {
		tui.Err("locate executable: %v", err)
		return
	}

	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		tui.Err("token: %v", err)
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tui.Err("listen: %v", err)
		return
	}

	s := &guiServer{
		token: hex.EncodeToString(tokenBytes),
		host:  ln.Addr().String(),
		exe:   exe,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /api/status", s.api(s.status))
	mux.HandleFunc("POST /api/device", s.api(s.saveDevice))
	mux.HandleFunc("GET /api/devices", s.api(s.findDevices))
	mux.HandleFunc("POST /api/job", s.api(s.startJob))
	mux.HandleFunc("GET /api/job", s.api(s.pollJob))
	mux.HandleFunc("POST /api/job/input", s.api(s.jobInput))
	mux.HandleFunc("POST /api/job/cancel", s.api(s.cancelJob))

	// Owning SIGINT/SIGTERM here also resets them to their defaults in the
	// children: a signal ignored by whatever launched the GUI would otherwise
	// stay ignored in them, and Cancel couldn't interrupt a job.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		s.shutdown(sig)
		os.Exit(130)
	}()

	url := fmt.Sprintf("http://%s/?token=%s", s.host, s.token)

	tui.OK("ipadecrypt GUI running at %s", url)
	tui.Info("keep this terminal open; press Ctrl-C to quit")

	if !guiNoBrowser {
		if err := openBrowser(url); err != nil {
			tui.Warn("open browser: %v (open the URL above manually)", err)
		}
	}

	if err := http.Serve(ln, s.guard(mux)); err != nil {
		tui.Err("serve: %v", err)
	}
}

// guard rejects requests whose Host isn't this listener (DNS rebinding)
// and, for every path, requests without the per-launch token. The page
// itself reads the token from its URL and sends it as a header.
func (s *guiServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		tok := r.Header.Get("X-Token")
		if tok == "" && r.URL.Path == "/" {
			tok = r.URL.Query().Get("token")
		}

		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *guiServer) page(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Write(guiPage)
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(format string, args ...any) error {
	return &apiError{http.StatusBadRequest, fmt.Sprintf(format, args...)}
}

// api adapts a JSON handler: the request body (if any) is decoded by fn,
// its result is encoded as JSON, and errors become {"error": "..."}.
func (s *guiServer) api(fn func(r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)

		res, err := fn(r)

		w.Header().Set("Content-Type", "application/json")

		if err != nil {
			status := http.StatusInternalServerError

			var ae *apiError
			if errors.As(err, &ae) {
				status = ae.status
			}

			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})

			return
		}

		json.NewEncoder(w).Encode(res)
	}
}

func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(v); err != nil {
		return badRequest("invalid request: %v", err)
	}

	return nil
}

// ---- status --------------------------------------------------------------

type guiStatus struct {
	Version          string `json:"version"`
	Cwd              string `json:"cwd"`
	Email            string `json:"email"`
	SignedIn         bool   `json:"signedIn"`
	Credential       bool   `json:"credential"`
	ArcadeCredential bool   `json:"arcadeCredential"`
	TestFlight       bool   `json:"testFlight"`
	Device           struct {
		Configured bool   `json:"configured"`
		USB        bool   `json:"usb"`
		Host       string `json:"host"`
		Port       int    `json:"port"`
		User       string `json:"user"`
		UDID       string `json:"udid"`
		AuthKind   string `json:"authKind"`
		KeyPath    string `json:"keyPath"`
	} `json:"device"`
}

// status reports what bootstrap has set up. It never returns secrets.
func (s *guiServer) status(*http.Request) (any, error) {
	cfg, paths, err := loadConfigOrDefault(rootDirOverride)
	if err != nil {
		return nil, err
	}

	var st guiStatus

	st.Version = resolveVersion()
	st.Cwd, _ = os.Getwd()
	st.Email = redact(cfg.Apple.Email)
	st.SignedIn = cfg.Apple.DirectoryServicesIdentifier != ""
	st.TestFlight = cfg.TestFlight.SessionID != ""

	if dsid := cfg.Apple.DirectoryServicesIdentifier; dsid != "" {
		_, err := loadCachedCredential(paths, dsid, false)
		st.Credential = err == nil
		_, err = loadCachedCredential(paths, dsid, true)
		st.ArcadeCredential = err == nil
	}

	d := cfg.Device
	st.Device.Configured = d.Host != "" || d.USB
	st.Device.USB = d.USB
	st.Device.Host = d.Host
	st.Device.Port = d.Port
	st.Device.User = d.User
	st.Device.UDID = d.UDID
	st.Device.AuthKind = d.Auth.Kind
	st.Device.KeyPath = d.Auth.KeyPath

	return st, nil
}

// ---- device settings -----------------------------------------------------

type guiDeviceRequest struct {
	USB      bool   `json:"usb"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	UDID     string `json:"udid"`
	AuthKind string `json:"authKind"`
	KeyPath  string `json:"keyPath"`
}

// saveDevice writes the device fields bootstrap would otherwise ask for with
// an arrow-key menu, which can't be answered from a child process. Secrets
// (SSH password, key passphrase, sudo password) are left to bootstrap's own
// prompts, which the page relays.
func (s *guiServer) saveDevice(r *http.Request) (any, error) {
	var req guiDeviceRequest
	if err := decodeBody(r, &req); err != nil {
		return nil, err
	}

	req.Host = strings.TrimSpace(req.Host)
	req.User = strings.TrimSpace(req.User)
	req.UDID = strings.TrimSpace(req.UDID)
	req.KeyPath = strings.TrimSpace(req.KeyPath)

	switch {
	case req.AuthKind != "password" && req.AuthKind != "key":
		return nil, badRequest("authentication must be password or key")
	case !req.USB && req.Host == "":
		return nil, badRequest("device host is required for a network connection")
	case req.User == "":
		return nil, badRequest("SSH user is required")
	case req.AuthKind == "key" && req.KeyPath == "":
		return nil, badRequest("SSH key path is required for key authentication")
	case req.Port < 0 || req.Port > 65535:
		return nil, badRequest("port must be between 1 and 65535")
	}

	if s.busy() {
		return nil, &apiError{http.StatusConflict, "a job is running"}
	}

	cfg, _, err := loadConfigOrDefault(rootDirOverride)
	if err != nil {
		return nil, err
	}

	d := &cfg.Device

	// A changed connection invalidates the secrets saved for the old one.
	if d.USB != req.USB || d.Host != req.Host || d.User != req.User || d.Auth.Kind != req.AuthKind || d.Auth.KeyPath != req.KeyPath {
		d.Auth.Password = ""
		d.Auth.KeyPassphrase = ""
	}

	// The saved host key identifies the device at its old address; keeping
	// it would let a later check move the config back to that device.
	if d.USB != req.USB || d.Host != req.Host {
		d.HostKey = ""
	}

	d.USB = req.USB
	d.User = req.User
	d.Auth.Kind = req.AuthKind
	d.Auth.KeyPath = ""

	if req.AuthKind == "key" {
		d.Auth.KeyPath = req.KeyPath
	}

	if req.USB {
		d.Host = ""
		d.UDID = req.UDID
		d.Port = orDefault(req.Port, 2222)
	} else {
		d.Host = req.Host
		d.UDID = ""
		d.Port = orDefault(req.Port, 22)
	}

	if err := cfg.Save(); err != nil {
		return nil, fmt.Errorf("save config: %w", err)
	}

	return map[string]bool{"ok": true}, nil
}

type guiFoundHost struct {
	Addr   string `json:"addr"`
	Name   string `json:"name,omitempty"`
	Banner string `json:"banner,omitempty"`
	Yours  bool   `json:"yours"` // same SSH host key as the saved device
}

type guiDevices struct {
	USB      []discover.USBDevice `json:"usb"`
	USBError string               `json:"usbError,omitempty"`
	Network  []guiFoundHost       `json:"network"`
	Subnets  []string             `json:"subnets"`
	Port     int                  `json:"port"`
}

// findDevices lists iOS devices on USB and SSH servers on the local network
// for the Setup form. The scan reads host keys only; it never logs in.
func (s *guiServer) findDevices(r *http.Request) (any, error) {
	cfg, _, err := loadConfigOrDefault(rootDirOverride)
	if err != nil {
		return nil, err
	}

	port := devicePort(cfg.Device)
	res := guiDevices{Port: port, USB: []discover.USBDevice{}, Network: []guiFoundHost{}}

	usb, err := discover.USBDevices(r.Context())
	if err != nil {
		res.USBError = err.Error()
	} else if usb != nil {
		res.USB = usb
	}

	ctx, cancel := context.WithTimeout(r.Context(), deviceScanTimeout)
	defer cancel()

	hosts, subnets, err := discover.ScanSSH(ctx, port)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("scan network: %w", err)
	}

	for _, sn := range subnets {
		res.Subnets = append(res.Subnets, sn.String())
	}

	for _, h := range hosts {
		res.Network = append(res.Network, guiFoundHost{
			Addr:   h.Addr,
			Name:   h.Name,
			Banner: h.Banner,
			Yours:  cfg.Device.HostKey != "" && h.Fingerprint == cfg.Device.HostKey,
		})
	}

	return res, nil
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}

	return v
}

// ---- jobs ----------------------------------------------------------------

type guiJobRequest struct {
	Kind string `json:"kind"`

	Target            string `json:"target"`
	OutputDir         string `json:"outputDir"`
	ExternalVersionID string `json:"externalVersionId"`
	Storefront        string `json:"storefront"`
	Version           string `json:"version"`
	Mode              string `json:"mode"` // auto | on-device | no-on-device

	NoVerify        bool   `json:"noVerify"`
	ExtraVerify     bool   `json:"extraVerify"`
	SkipAppex       bool   `json:"skipAppex"`
	KeepWatch       bool   `json:"keepWatch"`
	PatchDeviceType bool   `json:"patchDeviceType"`
	Uninstall       string `json:"uninstall"` // auto | force | never
	Mint            string `json:"mint"`      // missing | remint | arcade
	Accept          bool   `json:"accept"`
}

// jobArgs maps a request onto a fixed command line. Only the flags listed
// here can be set, and user values are passed as separate argv entries
// (no shell), with the positional argument after "--".
func jobArgs(req guiJobRequest) (title string, args []string, err error) {
	target := strings.TrimSpace(req.Target)

	needTarget := func(what string) error {
		if target == "" {
			return badRequest("%s is required", what)
		}

		return nil
	}

	addOutput := func() error {
		dir := strings.TrimSpace(req.OutputDir)
		if dir == "" {
			return nil
		}

		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return badRequest("output folder %q does not exist", dir)
		}

		args = append(args, "--output", dir)

		return nil
	}

	addDecryptFlags := func() {
		if req.NoVerify {
			args = append(args, "--no-verify")
		}

		if req.ExtraVerify {
			args = append(args, "--extra-verify")
		}

		if req.SkipAppex {
			args = append(args, "--skip-appex")
		}

		if req.KeepWatch {
			args = append(args, "--keep-watch")
		}

		args = append(args, "--verbose")
	}

	switch req.Kind {
	case "decrypt":
		if err := needTarget("an app"); err != nil {
			return "", nil, err
		}

		args = []string{"decrypt"}
		if err := addOutput(); err != nil {
			return "", nil, err
		}

		addDecryptFlags()

		if v := strings.TrimSpace(req.ExternalVersionID); v != "" {
			args = append(args, "--external-version-id", v)
		}

		if v := strings.TrimSpace(req.Storefront); v != "" {
			args = append(args, "--storefront", v)
		}

		switch req.Mode {
		case "", "auto":
		case "on-device":
			args = append(args, "--on-device")
		case "no-on-device":
			args = append(args, "--no-on-device")
		default:
			return "", nil, badRequest("unknown mode %q", req.Mode)
		}

		switch req.Uninstall {
		case "", "auto":
		case "force":
			args = append(args, "--force-uninstall")
		case "never":
			args = append(args, "--no-uninstall")
		default:
			return "", nil, badRequest("unknown uninstall option %q", req.Uninstall)
		}

		if req.PatchDeviceType {
			args = append(args, "--patch-device-type")
		}

		return "Decrypt " + target, append(args, "--", target), nil

	case "bootstrap":
		switch req.Mint {
		case "", "missing":
			return "Setup", []string{"bootstrap"}, nil
		case "remint":
			return "Setup", []string{"bootstrap", "--remint"}, nil
		case "arcade":
			return "Mint Apple Arcade credential", []string{"bootstrap", "--arcade"}, nil
		}

		return "", nil, badRequest("unknown mint option %q", req.Mint)

	case "testflight-bootstrap":
		return "TestFlight sign-in", []string{"bootstrap", "testflight"}, nil

	case "testflight-apps":
		return "TestFlight apps", []string{"testflight", "apps"}, nil

	case "testflight-versions":
		if err := needTarget("a TestFlight app ID"); err != nil {
			return "", nil, err
		}

		return "TestFlight versions " + target, []string{"testflight", "versions", "--", target}, nil

	case "testflight-link":
		if err := needTarget("a TestFlight link or code"); err != nil {
			return "", nil, err
		}

		args = []string{"testflight", "link"}
		if req.Accept {
			args = append(args, "--accept")
		}

		return "TestFlight link", append(args, "--", target), nil

	case "testflight-decrypt":
		if err := needTarget("a TestFlight app ID"); err != nil {
			return "", nil, err
		}

		args = []string{"testflight", "decrypt"}
		if err := addOutput(); err != nil {
			return "", nil, err
		}

		addDecryptFlags()

		if v := strings.TrimSpace(req.Version); v != "" {
			args = append(args, "--version", v)
		}

		return "TestFlight decrypt " + target, append(args, "--", target), nil
	}

	return "", nil, badRequest("unknown job %q", req.Kind)
}

func (s *guiServer) busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.job == nil {
		return false
	}

	s.job.mu.Lock()
	defer s.job.mu.Unlock()

	return s.job.running
}

func (s *guiServer) startJob(r *http.Request) (any, error) {
	var req guiJobRequest
	if err := decodeBody(r, &req); err != nil {
		return nil, err
	}

	title, args, err := jobArgs(req)
	if err != nil {
		return nil, err
	}

	var global []string
	if rootDirOverride != "" {
		global = append(global, "--root-dir", rootDirOverride)
	}

	if redactSensitive {
		global = append(global, "--redact")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.job != nil {
		s.job.mu.Lock()
		running := s.job.running
		s.job.mu.Unlock()

		if running {
			return nil, &apiError{http.StatusConflict, "another job is still running"}
		}
	}

	job := &guiJob{title: title, running: true, done: make(chan struct{})}

	c := exec.Command(s.exe, append(global, args...)...)
	c.Env = append(os.Environ(), "IPADECRYPT_GUI=1", "NO_COLOR=1")
	c.Stdout = job
	c.Stderr = job

	stdin, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}

	if err := c.Start(); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}

	job.cmd = c
	job.stdin = stdin
	s.job = job

	go func() {
		err := c.Wait()

		defer close(job.done)

		job.mu.Lock()
		defer job.mu.Unlock()

		job.running = false
		job.exitCode = 0

		if err != nil {
			job.exitCode = -1

			var ee *exec.ExitError
			if errors.As(err, &ee) {
				job.exitCode = ee.ExitCode()
			}
		}

		stdin.Close()
	}()

	return map[string]string{"title": title}, nil
}

type guiPoll struct {
	Title    string `json:"title"`
	Output   string `json:"output"`
	Next     int    `json:"next"`
	Running  bool   `json:"running"`
	ExitCode int    `json:"exitCode"`
}

// pollJob returns the current job's output from byte offset ?since=.
func (s *guiServer) pollJob(r *http.Request) (any, error) {
	since, _ := strconv.Atoi(r.URL.Query().Get("since"))

	s.mu.Lock()
	job := s.job
	s.mu.Unlock()

	if job == nil {
		return nil, nil
	}

	job.mu.Lock()
	defer job.mu.Unlock()

	data := job.out.Bytes()
	if since < 0 || since > len(data) {
		since = 0
	}

	return guiPoll{
		Title:    job.title,
		Output:   string(data[since:]),
		Next:     len(data),
		Running:  job.running,
		ExitCode: job.exitCode,
	}, nil
}

func (s *guiServer) runningJob() (*guiJob, error) {
	s.mu.Lock()
	job := s.job
	s.mu.Unlock()

	if job == nil {
		return nil, &apiError{http.StatusConflict, "no job is running"}
	}

	job.mu.Lock()
	running := job.running
	job.mu.Unlock()

	if !running {
		return nil, &apiError{http.StatusConflict, "no job is running"}
	}

	return job, nil
}

// jobInput answers the prompt the child is waiting on. The page sends one
// line per prompt: each prompt reads stdin with a fresh buffered reader, so
// lines written ahead of their prompt would be swallowed.
func (s *guiServer) jobInput(r *http.Request) (any, error) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeBody(r, &req); err != nil {
		return nil, err
	}

	if strings.ContainsAny(req.Text, "\r\n") {
		return nil, badRequest("input must be a single line")
	}

	job, err := s.runningJob()
	if err != nil {
		return nil, err
	}

	if _, err := io.WriteString(job.stdin, req.Text+"\n"); err != nil {
		return nil, fmt.Errorf("send input: %w", err)
	}

	return map[string]bool{"ok": true}, nil
}

// cancelJob interrupts the child so its own handler cleans up (e.g. removes
// an app it installed on the device); a second cancel kills it, like a second
// Ctrl-C in the CLI. Windows has no SIGINT for child processes, so it is
// killed there straight away.
func (s *guiServer) cancelJob(*http.Request) (any, error) {
	job, err := s.runningJob()
	if err != nil {
		return nil, err
	}

	job.mu.Lock()
	force := job.interrupted || runtime.GOOS == "windows"
	job.interrupted = true
	job.mu.Unlock()

	if force {
		err = job.cmd.Process.Kill()
	} else {
		err = job.cmd.Process.Signal(os.Interrupt)
	}

	if err != nil && !errors.Is(err, os.ErrProcessDone) {
		return nil, fmt.Errorf("cancel: %w", err)
	}

	return map[string]bool{"forced": force}, nil
}

// shutdown stops the running job before the GUI exits. A terminal Ctrl-C
// already reaches the child (same process group), so it is only waited on;
// other signals are forwarded as an interrupt. A child that hasn't exited
// after its cleanup window is killed.
func (s *guiServer) shutdown(sig os.Signal) {
	job, err := s.runningJob()
	if err != nil {
		return
	}

	tui.Warn("stopping %s", job.title)

	if sig != os.Interrupt && runtime.GOOS != "windows" {
		job.cmd.Process.Signal(os.Interrupt)
	}

	select {
	case <-job.done:
	case <-time.After(15 * time.Second):
		job.cmd.Process.Kill()
		<-job.done
	}
}

func openBrowser(url string) error {
	var c *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		c = exec.Command("open", url)
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		c = exec.Command("xdg-open", url)
	}

	return c.Start()
}
