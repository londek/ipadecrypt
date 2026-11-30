//go:build windows

package main

import "os/exec"

// stopServer terminates the GUI server. Windows has no child-process signals,
// so the server is killed; it has no on-device job cleanup to run there.
func stopServer(server *exec.Cmd) {
	if server.Process == nil {
		return
	}

	server.Process.Kill()
}
