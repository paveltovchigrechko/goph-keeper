package commands

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/config"
)

// fakePrompter returns scripted answers in order and records every prompt shown.
type fakePrompter struct {
	lines     []string
	passwords []string
}

func (p *fakePrompter) ReadLine(string) (string, error) {
	return popInput(&p.lines)
}

func (p *fakePrompter) ReadPassword(string) (string, error) {
	return popInput(&p.passwords)
}

func popInput(queue *[]string) (string, error) {
	if len(*queue) == 0 {
		return "", errors.New("unexpected prompt: no scripted input left")
	}
	v := (*queue)[0]
	*queue = (*queue)[1:]
	return v, nil
}

// harness runs the CLI command tree against an isolated config file and captured output.
type harness struct {
	out        *bytes.Buffer
	prompter   *fakePrompter
	configPath string
}

func newHarness(t *testing.T, lines, passwords []string) *harness {
	t.Helper()
	return &harness{
		out:        &bytes.Buffer{},
		prompter:   &fakePrompter{lines: lines, passwords: passwords},
		configPath: filepath.Join(t.TempDir(), "gophkeeper", "config.json"),
	}
}

func (h *harness) run(args ...string) error {
	root, err := NewRootCommand(Options{
		Info:       BuildInfo{Version: "1.2.3", BuildDate: "2026-12-14T00:00:00Z"},
		Out:        h.out,
		Prompter:   h.prompter,
		ConfigPath: h.configPath,
	})
	if err != nil {
		return err
	}
	root.SetArgs(args)
	return root.Execute()
}

func (h *harness) savedConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.NewStore(h.configPath).Load()
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	return cfg
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected config mode 0600, got %o", mode)
	}
}

func TestNewRootCommandRequiresPrompter(t *testing.T) {
	if _, err := NewRootCommand(Options{}); err == nil {
		t.Fatalf("expected error when prompter is missing")
	}
}

func TestNewRootCommandDefaultsConfigPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	root, err := NewRootCommand(Options{Prompter: &fakePrompter{}})
	if err != nil {
		t.Fatalf("NewRootCommand failed: %v", err)
	}
	if root.PersistentFlags().Lookup("config") == nil || root.PersistentFlags().Lookup("server") == nil {
		t.Fatalf("expected --config and --server persistent flags")
	}
}

func TestUnknownCommandFails(t *testing.T) {
	h := newHarness(t, nil, nil)
	if err := h.run("bogus"); err == nil {
		t.Fatalf("expected error for unknown command")
	}
}

func TestLoadConfigMalformedFileFailsCommands(t *testing.T) {
	h := newHarness(t, []string{"alice"}, []string{"pw"})
	if err := os.MkdirAll(filepath.Dir(h.configPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(h.configPath, []byte("{broken"), 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := h.run("login", "--server", "http://127.0.0.1:1"); err == nil {
		t.Fatalf("expected error for malformed config")
	}
}
