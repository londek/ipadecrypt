//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// stopServer asks the GUI server to shut down. SIGTERM reaches its own signal
// handler, which interrupts any running job (so an on-device decrypt can clean
// up) before the server exits.
func stopServer(server *exec.Cmd) {
	if server.Process == nil {
		return
	}

	server.Process.Signal(syscall.SIGTERM)
}
