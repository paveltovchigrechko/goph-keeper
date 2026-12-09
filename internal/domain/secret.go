package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type SecretType string

const (
	SecretTypeCredentials SecretType = "credentials"
	SecretTypeText        SecretType = "text"
	SecretTypeBinary      SecretType = "binary"
	SecretTypeCard        SecretType = "card"
)

var (
	cardNumberRegex = regexp.MustCompile(`^[0-9]{12,19}$`)
	cardExpiryRegex = regexp.MustCompile(`^(0[1-9]|1[0-2])/[0-9]{2}$`)
	cardCVVRegex    = regexp.MustCompile(`^[0-9]{3,4}$`)
)

func (t SecretType) IsValid() bool {
	switch t {
	case SecretTypeCredentials, SecretTypeText, SecretTypeBinary, SecretTypeCard:
		return true
	default:
		return false
	}
}

func ParseSecretType(s string) (SecretType, error) {
	st := SecretType(strings.ToLower(strings.TrimSpace(s)))
	if !st.IsValid() {
		return "", fmt.Errorf("%w: unsupported secret type %q", ErrInvalidInput, s)
	}

	return st, nil
}

type CredentialsData struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func (c *CredentialsData) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: credentials data is required", ErrInvalidInput)
	}

	if strings.TrimSpace(c.Login) == "" {
		return fmt.Errorf("%w: credentials login is required", ErrInvalidInput)
	}

	if c.Password == "" {
		return fmt.Errorf("%w: credentials password is required", ErrInvalidInput)
	}

	return nil
}

type TextData struct {
	Content string `json:"content"`
}

func (t *TextData) Validate() error {
	if t == nil {
		return fmt.Errorf("%w: text data is required", ErrInvalidInput)
	}

	if t.Content == "" {
		return fmt.Errorf("%w: text content is required", ErrInvalidInput)
	}

	return nil
}

type BinaryData struct {
	Filename string `json:"filename,omitempty"`
	Data     []byte `json:"data"`
}

func (b *BinaryData) Validate() error {
	if b == nil {
		return fmt.Errorf("%w: binary data is required", ErrInvalidInput)
	}

	if len(b.Data) == 0 {
		return fmt.Errorf("%w: binary data bytes are required", ErrInvalidInput)
	}

	return nil
}

type CardData struct {
	Number string `json:"number"`
	Holder string `json:"holder"`
	Expiry string `json:"expiry"`
	CVV    string `json:"cvv"`
}

func (c *CardData) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: card data is required", ErrInvalidInput)
	}

	normalizedNumber := strings.NewReplacer(" ", "", "-", "").Replace(c.Number)
	if !cardNumberRegex.MatchString(normalizedNumber) {
		return fmt.Errorf("%w: card number must contain 12-19 digits", ErrInvalidInput)
	}

	if strings.TrimSpace(c.Holder) == "" {
		return fmt.Errorf("%w: card holder is required", ErrInvalidInput)
	}

	if !cardExpiryRegex.MatchString(c.Expiry) {
		return fmt.Errorf("%w: card expiry must be in MM/YY format", ErrInvalidInput)
	}

	if !cardCVVRegex.MatchString(c.CVV) {
		return fmt.Errorf("%w: card CVV must contain 3-4 digits", ErrInvalidInput)
	}

	return nil
}

type SecretPayload struct {
	Type        SecretType        `json:"type"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Credentials *CredentialsData  `json:"credentials,omitempty"`
	Text        *TextData         `json:"text,omitempty"`
	Binary      *BinaryData       `json:"binary,omitempty"`
	Card        *CardData         `json:"card,omitempty"`
}

func NewCredentialsPayload(data CredentialsData, metadata map[string]string) (*SecretPayload, error) {
	p := &SecretPayload{
		Type:        SecretTypeCredentials,
		Metadata:    cloneMetadata(metadata),
		Credentials: &data,
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return p, nil
}

func NewTextPayload(data TextData, metadata map[string]string) (*SecretPayload, error) {
	p := &SecretPayload{
		Type:     SecretTypeText,
		Metadata: cloneMetadata(metadata),
		Text:     &data,
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return p, nil
}

func NewBinaryPayload(data BinaryData, metadata map[string]string) (*SecretPayload, error) {
	dataCopy := &BinaryData{
		Filename: data.Filename,
		Data:     append([]byte(nil), data.Data...),
	}

	p := &SecretPayload{
		Type:     SecretTypeBinary,
		Metadata: cloneMetadata(metadata),
		Binary:   dataCopy,
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return p, nil
}

func NewCardPayload(data CardData, metadata map[string]string) (*SecretPayload, error) {
	p := &SecretPayload{
		Type:     SecretTypeCard,
		Metadata: cloneMetadata(metadata),
		Card:     &data,
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return p, nil
}

func (p *SecretPayload) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: secret payload is required", ErrInvalidInput)
	}

	if !p.Type.IsValid() {
		return fmt.Errorf("%w: invalid secret type %q", ErrInvalidInput, p.Type)
	}

	for k := range p.Metadata {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("%w: metadata key must not be empty", ErrInvalidInput)
		}
	}

	// Check how many data types are provided, we want exactly one type not equal to nil.
	populated := 0
	if p.Credentials != nil {
		populated++
	}

	if p.Text != nil {
		populated++
	}

	if p.Binary != nil {
		populated++
	}

	if p.Card != nil {
		populated++
	}

	if populated != 1 {
		return fmt.Errorf("%w: exactly one typed payload must be populated", ErrInvalidInput)
	}

	switch p.Type {
	case SecretTypeCredentials:
		return p.Credentials.Validate()
	case SecretTypeText:
		return p.Text.Validate()
	case SecretTypeBinary:
		return p.Binary.Validate()
	case SecretTypeCard:
		return p.Card.Validate()
	default:
		return fmt.Errorf("%w: unsupported secret type %q", ErrInvalidInput, p.Type)
	}
}

func (p *SecretPayload) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	return json.Marshal(p)
}

func UnmarshalSecretPayload(data []byte) (*SecretPayload, error) {
	var p SecretPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	return &p, nil
}

type SecretRecord struct {
	ID         string     `json:"id"`
	OwnerID    string     `json:"owner_id"`
	Type       SecretType `json:"type"`
	CipherText []byte     `json:"ciphertext"`
	Version    int64      `json:"version"`
	UpdatedAt  time.Time  `json:"updated_at"`
	Deleted    bool       `json:"deleted"`
}

func (r *SecretRecord) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: secret record is required", ErrInvalidInput)
	}

	if !r.Type.IsValid() {
		return fmt.Errorf("%w: invalid secret type %q", ErrInvalidInput, r.Type)
	}

	if !r.Deleted && len(r.CipherText) == 0 {
		return fmt.Errorf("%w: ciphertext is required", ErrInvalidInput)
	}

	if r.Version < 1 {
		return fmt.Errorf("%w: version must be greater or equal to 1", ErrInvalidInput)
	}

	return nil
}

func cloneMetadata(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}

	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}

	return cp
}
