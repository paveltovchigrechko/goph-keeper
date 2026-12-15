package commands

import (
	"runtime"
	"strings"
	"testing"
)

func TestVersoinCommandPrintsBuildInfo(t *testing.T) {
	h := newHarness(t, nil, nil)
	if err := h.run("version"); err != nil {
		t.Fatalf("version failed: %v", err)
	}

	out := h.out.String()
	for _, want := range []string{
		"gophkeeper version 1.2.3",
		"build date: 2026-12-14T00:00:00Z",
		"platform: " + runtime.GOOS + "/" + runtime.GOARCH,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output:\n%s", want, out)
		}
	}
}

func TestVersionRejectsWxtraArgs(t *testing.T) {
	h := newHarness(t, nil, nil)
	if err := h.run("version", "extra"); err == nil {
		t.Fatalf("expected error for unexpected arguments")
	}
}
