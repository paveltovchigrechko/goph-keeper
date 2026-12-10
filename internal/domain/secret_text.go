package domain

import (
	"bytes"
	"errors"
	"testing"
)

func TestSecretType(t *testing.T) {
	valid := []string{"credentials", "CREDENTIALS", " text ", "binary", "card"}
	for _, raw := range valid {
		st, err := ParseSecretType(raw)
		if err != nil {
			t.Fatalf("ParseSecretType(%q) unexpected error: %v", raw, err)
		}

		if !st.IsValid() {
			t.Fatalf("expected parsed type %q to be valid", st)
		}
	}

	invalid := []string{"", "otp", "unknown", "credit_card"}
	for _, raw := range invalid {
		if _, err := ParseSecretType(raw); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ParseSecretType(%q) expected ErrInvalidInput, got %v", raw, err)
		}
	}
}

func TestCredentialsPayloadRoundTripAndValidation(t *testing.T) {
	meta := map[string]string{"site": "example.com", "note": "work account"}
	payload, err := NewCredentialsPayload(CredentialsData{
		Login:    "alice",
		Password: "s3cr3t-password",
	}, meta)

	if err != nil {
		t.Fatalf("NewCredentialsPayload failed: %v", err)
	}

	// Mutating original metadata should not affect payload.
	meta["site"] = "mutated.com"
	if payload.Metadata["site"] != "example.com" {
		t.Fatalf("expected metadata to be cloned, got %q", payload.Metadata["site"])
	}

	raw, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	decoded, err := UnmarshalSecretPayload(raw)
	if err != nil {
		t.Fatalf("UnmarshalSecretPayload failed: %v", err)
	}

	if decoded.Type != SecretTypeCredentials || decoded.Credentials == nil {
		t.Fatalf("unexpected decoded payload: %+v", decoded)
	}

	if decoded.Credentials.Login != "alice" || decoded.Credentials.Password != "s3cr3t-password" {
		t.Fatalf("decoded credentials mismatch: %+v", decoded.Credentials)
	}

	if decoded.Metadata["note"] != "work account" {
		t.Fatalf("decoded metadata mismatch: %+v", decoded.Metadata)
	}

	// Invalid case
	if _, err := NewCredentialsPayload(CredentialsData{Login: "", Password: "pw"}, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty login, got %v", err)
	}

	if _, err := NewCredentialsPayload(CredentialsData{Login: "alice", Password: ""}, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty password, got %v", err)
	}

	var nilCreds *CredentialsData
	if err := nilCreds.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil CredentialsData, got %v", err)
	}
}

func TestTextPayloadRoundTripAndValidation(t *testing.T) {
	payload, err := NewTextPayload(TextData{
		Content: "recovery codes: 1234 5678",
	}, map[string]string{
		"service": "github",
	})

	if err != nil {
		t.Fatalf("NewTextPayload failed: %v", err)
	}

	raw, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	decoded, err := UnmarshalSecretPayload(raw)
	if err != nil {
		t.Fatalf("UnmarshalSecretPayload failed: %v", err)
	}

	if decoded.Type != SecretTypeText || decoded.Text == nil ||
		decoded.Text.Content != "recovery codes 1234 5678" {
		t.Fatalf("decoded text mismatch %+v", decoded)
	}

	// Invalid case
	if _, err := NewTextPayload(TextData{
		Content: "",
	}, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty text, got %v", err)
	}

	var nilCreds *TextData
	if err := nilCreds.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil TextData, got %v", err)
	}
}

func TestBinaryPayloadRoundTripAndValidation(t *testing.T) {
	originalBytes := []byte{0x00, 0x01, 0xFE, 0xFF, 0x42}
	payload, err := NewBinaryPayload(BinaryData{
		Filename: "id_ed25519",
		Data:     originalBytes,
	}, map[string]string{"purpose": "ssh key"})

	if err != nil {
		t.Fatalf("NewBinaryPayload failed: %v", err)
	}

	// Mutating original bytes should not affect payload.
	originalBytes[0] = 0xAA
	if payload.Binary.Data[0] != 0x00 {
		t.Fatalf("expected binary data to be copied")
	}

	raw, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	decoded, err := UnmarshalSecretPayload(raw)
	if err != nil {
		t.Fatalf("UnmarshalSecretPayload failed: %v", err)
	}

	if decoded.Type != SecretTypeBinary || decoded.Binary == nil {
		t.Fatalf("unexpected decoded binary payload: %+v", decoded)
	}

	if decoded.Binary.Filename != "id_ed25519" || !bytes.Equal(decoded.Binary.Data, []byte{0x00, 0x01, 0xFE, 0xFF, 0x42}) {
		t.Fatalf("decoded binary mismatch: %+v", decoded.Binary)
	}

	// Invalid case
	if _, err := NewBinaryPayload(BinaryData{
		Filename: "empty.bin",
		Data:     nil,
	}, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty binary data, got %v", err)
	}

	var nilBin *BinaryData
	if err := nilBin.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrinvalidInput for nil BinaryData, got %v", err)
	}
}

func TestCardPayloadRoundTripAndValidation(t *testing.T) {
	payload, err := NewCardPayload(CardData{
		Number: "4111 1111-1111 1111",
		Holder: "ALICE SMITH",
		Expiry: "12/29",
		CVV:    "123",
	}, map[string]string{"bank": "Example Bank"})

	if err != nil {
		t.Fatalf("NewCardPayload failed: %v", err)
	}

	raw, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	decoded, err := UnmarshalSecretPayload(raw)
	if err != nil {
		t.Fatalf("UnmarshalSecretPayload failed: %v", err)
	}

	if decoded.Type != SecretTypeCard || decoded.Card == nil || decoded.Card.Holder != "ALICE SMITH" {
		t.Fatalf("decoded card mismatch: %+v", decoded)
	}

	// Invalid cases
	invalidCards := []CardData{
		{Number: "12345", Holder: "ALICE", Expiry: "12/29", CVV: "123"},
		{Number: "4111111111111111", Holder: "  ", Expiry: "12/29", CVV: "123"},
		{Number: "4111111111111111", Holder: "ALICE", Expiry: "13/29", CVV: "123"},
		{Number: "4111111111111111", Holder: "ALICE", Expiry: "12/2029", CVV: "123"},
		{Number: "4111111111111111", Holder: "ALICE", Expiry: "12/29", CVV: "12"},
		{Number: "4111111111111111", Holder: "ALICE", Expiry: "12/29", CVV: "abc"},
	}

	for _, card := range invalidCards {
		if _, err := NewCardPayload(card, nil); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for card %+v, got %v", card, err)
		}
	}

	var nilCard *CardData
	if err := nilCard.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil CardFata, got %v", err)
	}
}

func TestSecretPayloadValidationEdgeCases(t *testing.T) {
	var nilPayload *SecretPayload
	if err := nilPayload.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil payload, got %v", err)
	}

	tests := []struct {
		name    string
		payload SecretPayload
	}{
		{
			name:    "invalid type",
			payload: SecretPayload{Type: "invalid", Text: &TextData{Content: "hi"}},
		},
		{
			name:    "empty metadata key",
			payload: SecretPayload{Type: SecretTypeText, Metadata: map[string]string{" ": "v"}, Text: &TextData{Content: "hi"}},
		},
		{
			name:    "no typed data populated",
			payload: SecretPayload{Type: SecretTypeText},
		},
		{
			name: "multiple typed data populated",
			payload: SecretPayload{
				Type: SecretTypeText,
				Text: &TextData{Content: "hi"},
				Credentials: &CredentialsData{
					Login:    "a",
					Password: "b",
				},
			},
		},
		{
			name: "mismatched type and data",
			payload: SecretPayload{
				Type: SecretTypeCard,
				Text: &TextData{Content: "hi"},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.payload.Validate(); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}

			if _, err := test.payload.Marshal(); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Marshal expected ErrInvalidInput, got %v", err)
			}
		})
	}

	if _, err := UnmarshalSecretPayload([]byte("{not valid json}")); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for malformed KSON, got %v", err)
	}

	if _, err := UnmarshalSecretPayload([]byte(`{"type":"text"}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid unmarshaled payload, got %v", err)
	}
}

func TestSecretRecordValidate(t *testing.T) {
	valid := &SecretRecord{
		ID:         "sec-1",
		OwnerID:    "usr-1",
		Type:       SecretTypeText,
		CipherText: []byte("encrypted-bytes"),
		Version:    1,
	}

	if err := valid.Validate(); err != nil {
		t.Fatalf("unexpected error for valid record: %v", err)
	}

	deletedWithoutCipherText := &SecretRecord{
		ID:      "sec-2",
		OwnerID: "usr-2",
		Type:    SecretTypeText,
		Version: 2,
		Deleted: true,
	}

	if err := deletedWithoutCipherText.Validate(); err != nil {
		t.Fatalf("unexpected error for deleted record: %v", err)
	}

	var nilRec *SecretRecord
	if err := nilRec.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil record, got %v", err)
	}

	invalid := []*SecretRecord{
		{Type: "bad", CipherText: []byte("x"), Version: 1},
		{Type: SecretTypeText, CipherText: nil, Version: 1},
		{Type: SecretTypeText, CipherText: []byte("x"), Version: 0},
	}

	for _, rec := range invalid {
		if err := rec.Validate(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for record %+v, got %v", rec, err)
		}
	}
}
