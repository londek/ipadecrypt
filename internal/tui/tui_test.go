package tui

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrimaryListRendering(t *testing.T) {
	previous := Out
	defer func() { Out = previous }()

	var output bytes.Buffer

	Out = &output

	Heading("Example Developer")
	Item("Example App (123)")

	want := "  Example Developer\n    • Example App (123)\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
}

func TestLiveGUIRecords(t *testing.T) {
	previousOut, previousRecords := Out, guiRecords
	defer func() { Out, guiRecords = previousOut, previousRecords }()

	var output bytes.Buffer

	Out = &output

	for _, enabled := range []bool{false, true} {
		output.Reset()

		guiRecords = enabled

		live := NewLive()
		live.Spin("downloading")
		live.Progress(5, 10)
		live.Message("downloading (1 MB)")
		live.Progress(0, 0)
		live.Progress(10, 10)
		live.OK("done")

		// Within the throttle window only the new step and the completed
		// bar are sent.
		want := "  downloading\n  [ok] done\n"
		if enabled {
			want = "@@live 0 0 downloading\n  downloading\n@@live 10 10 downloading (1 MB)\n@@live-end\n  [ok] done\n"
		}

		if output.String() != want {
			t.Fatalf("records=%v: output = %q, want %q", enabled, output.String(), want)
		}
	}
}

func TestStatusNotTruncatedOffTerminal(t *testing.T) {
	previous := Out
	defer func() { Out = previous }()

	var output bytes.Buffer

	Out = &output

	msg := strings.Repeat("x", 150)
	Err("%s", msg)

	want := "  [err] " + msg + "\n"
	if output.String() != want {
		t.Fatalf("output = %q, want %q", output.String(), want)
	}
}
