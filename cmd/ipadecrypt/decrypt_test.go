package main

import (
	"errors"
	"testing"
)

func TestRemoteDownloadFailureKeepsSentinelClassification(t *testing.T) {
	err := &remoteDownloadError{cause: errors.New("validate package platform: downloaded package does not declare iPhoneOS support")}

	if !errors.Is(err, errRemoteDownloadFailed) {
		t.Fatal("errors.Is(err, errRemoteDownloadFailed) = false; the download-failed branch would stop matching")
	}
}

func TestRemoteDownloadFailureKeepsCauseUnwrappable(t *testing.T) {
	cause := errors.New("validate package platform: downloaded package does not declare iPhoneOS support")
	err := &remoteDownloadError{cause: cause}

	got := errors.Unwrap(err)
	if got == nil {
		t.Fatal("errors.Unwrap(err) = nil; the CLI prints the unwrapped cause, so users would see <nil>")
	}

	if got != cause {
		t.Fatalf("errors.Unwrap(err) = %v, want %v", got, cause)
	}
}
