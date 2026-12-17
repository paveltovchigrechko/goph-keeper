package prompt

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

func pipeWith(t *testing.T, input string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() { _ = r.Close() })

	if _, err := io.WriteString(w, input); err != nil {
		t.Fatalf("write pipe: %v", err)
	}

	_ = w.Close()

	return r
}

func TestReadLineFromNonTerminal(t *testing.T) {
	var out bytes.Buffer
	term := NewTerminal(pipeWith(t, "alice\r\nsecond\nlast-without-newline"), &out)

	line, err := term.ReadLine("Login: ")
	if err != nil || line != "alice" {
		t.Fatalf("first line: %q err=%v", line, err)
	}

	if out.String() != "Login: " {
		t.Fatalf("expected prompt to be written, got %q", out.String())
	}

	line, err = term.ReadLine("")
	if err != nil || line != "second" {
		t.Fatalf("second line: %q err=%v", line, err)
	}

	line, err = term.ReadLine("")
	if err != nil || line != "last-without-newline" {
		t.Fatalf("final unterminated line: %q err=%v", line, err)
	}

	if _, err := term.ReadLine(""); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after input is exhausted, got %v", err)
	}
}

func TestReadPasswordFromnonTerminalFallsBackToLine(t *testing.T) {
	var out bytes.Buffer
	term := NewTerminal(pipeWith(t, "s3cr3t\n"), &out)

	pw, err := term.ReadPassword("Master password: ")
	if err != nil || pw != "s3cr3t" {
		t.Fatalf("ReadPassword: %q err=%v", pw, err)
	}

	if out.String() != "Master password: " {
		t.Fatalf("unexpected prompt output: %q", out.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestPromptWriteFailuresAreReported(t *testing.T) {
	term := NewTerminal(pipeWith(t, "x\n"), failingWriter{})

	if _, err := term.ReadLine("Login: "); err == nil {
		t.Fatalf("expected ReadLine to report prompt write failure")
	}

	if _, err := term.ReadPassword("Password: "); err == nil {
		t.Fatalf("expected ReadPassword to report prompt write failure")
	}
}
