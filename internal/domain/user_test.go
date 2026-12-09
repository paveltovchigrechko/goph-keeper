package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateLogin(t *testing.T) {
	tests := []struct {
		name    string
		login   string
		wantErr bool
	}{
		{name: "valid min length", login: "abc", wantErr: false},
		{name: "valid typical", login: "alice_123", wantErr: false},
		{name: "valid email-like", login: "user@example.com", wantErr: false},
		{name: "valid max length", login: strings.Repeat("a", MaxLoginLength), wantErr: false},
		{name: "empty", login: "", wantErr: true},
		{name: "too short", login: "ab", wantErr: true},
		{name: "too long", login: strings.Repeat("a", MaxLoginLength+1), wantErr: true},
		{name: "leading space", login: " alice", wantErr: true},
		{name: "trailing space", login: "alice ", wantErr: true},
		{name: "internal space", login: "alice smith", wantErr: true},
		{name: "tab character", login: "alice\tsmith", wantErr: true},
		{name: "newline character", login: "alice\nsmith", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateLogin(test.login)
			if test.wantErr {
				if err == nil {
					t.Fatalf("expected error for login %q, got nil", test.login)
				}
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error for login %q: %v", test.login, err)
			}
		})
	}
}
