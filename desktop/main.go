// Command ipadecrypt-gui is a native desktop window around the ipadecrypt CLI's
// built-in web GUI.
//
// It is a thin launcher: it runs `ipadecrypt gui --no-browser`, reads the
// local URL that command prints, and shows that page in the operating system's
// own webview (WebKit on macOS, WebKit2GTK on Linux, WebView2 on Windows) as a
// real application window - no browser, no URL bar. Because the page is served
// by the ordinary CLI, every feature, prompt and security check is exactly the
// same as `ipadecrypt gui`; this program only supplies the window.
//
// The CLI stays a separate, pure-Go, CGO-free binary. This wrapper is the only
// piece that needs CGO and the platform webview libraries, so it lives in its
// own module and never affects how the CLI is built or released.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sync/atomic"
	"time"

	webview "github.com/webview/webview_go"
)

const (
	windowTitle   = "ipadecrypt"
	windowWidth   = 1024
	windowHeight  = 740
	startupTimout = 30 * time.Second
)

// localURL matches the loopback address and per-launch token the `gui` command
// prints, independent of the words around it, so a reworded log line still
// works.
var localURL = regexp.MustCompile(`https?://127\.0\.0\.1:\d+/\?token=\S+`)

func main() {
	// webview must own the main OS thread.
	runtime.LockOSThread()

	cli, err := locateCLI()
	if err != nil {
		fatal("%v", err)
	}

	// Start the CLI's web GUI server. It runs as the real ipadecrypt binary,
	// so the jobs it launches (decrypt, bootstrap, …) are its own subcommands.
	server := exec.Command(cli, "gui", "--no-browser")
	server.Stdout = os.Stdout

	stderr, err := server.StderrPipe()
	if err != nil {
		fatal("capture server output: %v", err)
	}

	if err := server.Start(); err != nil {
		fatal("start ipadecrypt gui: %v", err)
	}

	url, err := awaitURL(stderr, startupTimout)
	if err != nil {
		stopServer(server)
		fatal("%v", err)
	}

	var windowClosed atomic.Bool

	serverDone := make(chan struct{})

	go func() {
		server.Wait()
		close(serverDone)
	}()

	w := webview.New(false)
	defer w.Destroy()

	// If the server exits on its own (crash, or it was killed), close the
	// window so the app doesn't hang on a dead page.
	go func() {
		<-serverDone

		if !windowClosed.Load() {
			w.Terminate()
		}
	}()

	w.SetTitle(windowTitle)
	w.SetSize(windowWidth, windowHeight, webview.HintNone)
	w.Navigate(url)
	w.Run() // blocks until the window is closed or Terminate is called

	windowClosed.Store(true)

	stopServer(server)
	waitFor(serverDone, 5*time.Second, func() { server.Process.Kill() })
}

// awaitURL reads the server's stderr until it prints its local URL, copying
// every line through to this program's stderr so the server's own messages
// stay visible. It fails if the server exits or stays silent first.
func awaitURL(stderr io.Reader, timeout time.Duration) (string, error) {
	type result struct {
		url string
	}

	found := make(chan result, 1)

	go func() {
		scanner := bufio.NewScanner(stderr)
		sent := false

		for scanner.Scan() {
			line := scanner.Text()
			fmt.Fprintln(os.Stderr, line)

			if !sent {
				if m := localURL.FindString(line); m != "" {
					found <- result{url: m}
					sent = true
				}
			}
		}

		if !sent {
			close(found)
		}
	}()

	select {
	case r, ok := <-found:
		if !ok {
			return "", errors.New("ipadecrypt gui stopped before it was ready")
		}

		return r.url, nil
	case <-time.After(timeout):
		return "", errors.New("ipadecrypt gui did not start in time")
	}
}

// locateCLI finds the ipadecrypt binary: an explicit IPADECRYPT_BIN, then a
// copy next to this program (how the packaged app ships), then PATH.
func locateCLI() (string, error) {
	name := "ipadecrypt"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	if p := os.Getenv("IPADECRYPT_BIN"); p != "" {
		if isExecutable(p) {
			return p, nil
		}

		return "", fmt.Errorf("IPADECRYPT_BIN=%s is not an executable file", p)
	}

	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}

		beside := filepath.Join(filepath.Dir(exe), name)
		if isExecutable(beside) {
			return beside, nil
		}
	}

	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}

	return "", fmt.Errorf("can't find the %s binary; put it next to this app, set IPADECRYPT_BIN, or add it to PATH", name)
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}

	// On Windows any regular file with the right name is runnable; on Unix it
	// needs an execute bit.
	if runtime.GOOS == "windows" {
		return true
	}

	return info.Mode()&0o111 != 0
}

func waitFor(done <-chan struct{}, timeout time.Duration, onTimeout func()) {
	select {
	case <-done:
	case <-time.After(timeout):
		onTimeout()
		<-done
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ipadecrypt-gui: "+format+"\n", args...)
	os.Exit(1)
}
