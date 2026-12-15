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

type Terminal struct {
	in     *os.File
	reader *bufio.Reader
	out    io.Writer
}

func NewTerminal(in *os.File, out io.Writer) *Terminal {
	return &Terminal{in: in, reader: bufio.NewReader(in), out: out}
}

func (t *Terminal) ReadLine(prompt string) (string, error) {
	if _, err := fmt.Fprint(t.out, prompt); err != nil {
		return "", fmt.Errorf("write prompt: %v", err)
	}

	return t.readLine()
}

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
