// Package prompt provides interactive terminal input for the Gophkeeper CLI.
// Passwords are read without echo when stdin is a terminal, and read as plain
// lines otherwise so the CLI can be scripted with piped input.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Terminal reads user input from a file and writes prompts to out.
type Terminal struct {
	in     *os.File
	reader *bufio.Reader
	out    io.Writer
}

// NewTerminal constructs a Terminal reading from in and writing prompts to out.
func NewTerminal(in *os.File, out io.Writer) *Terminal {
	return &Terminal{in: in, reader: bufio.NewReader(in), out: out}
}

// ReadLine prints prompt and returns the next input line without its line terminator.
func (t *Terminal) ReadLine(prompt string) (string, error) {
	if _, err := fmt.Fprint(t.out, prompt); err != nil {
		return "", fmt.Errorf("write prompt: %v", err)
	}

	return t.readLine()
}

// ReadPassword prints prompt and returns the next input line. When stdin is a terminal,
// the input is not echoed back to the user.
func (t *Terminal) ReadPassword(prompt string) (string, error) {
	if _, err := fmt.Fprint(t.out, prompt); err != nil {
		return "", fmt.Errorf("write prompt: %v", err)
	}

	fd := int(t.in.Fd())
	if !term.IsTerminal(fd) {
		return t.readLine()
	}

	raw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(t.out)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	return string(raw), nil
}

func (t *Terminal) readLine() (string, error) {
	line, err := t.reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}

	return strings.TrimRight(line, "\r\n"), nil
}
