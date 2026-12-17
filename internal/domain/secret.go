package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SecretType indentifies the kind of private data stored in a secret record.
type SecretType string

const (
	// SecretTypeCredentials represents a login/password pair.
	SecretTypeCredentials SecretType = "credentials"
	// SecretTypeText represents arbitrary plain-text data.
	SecretTypeText SecretType = "text"
	// SecretTypeBinary represents arbitrary binary data.
	SecretTypeBinary SecretType = "binary"
	// SecretTypeCard represents bakn card details.
	SecretTypeCard SecretType = "card"
)

var (
	cardNumberRegex = regexp.MustCompile(`^[0-9]{12,19}$`)
	cardExpiryRegex = regexp.MustCompile(`^(0[1-9]|1[0-2])/[0-9]{2}$`)
	cardCVVRegex    = regexp.MustCompile(`^[0-9]{3,4}$`)
)

// IsValid reports whether t is one of the supported SecretType values.
func (t SecretType) IsValid() bool {
	switch t {
	case SecretTypeCredentials, SecretTypeText, SecretTypeBinary, SecretTypeCard:
		return true
	default:
		return false
	}
}

// ParseSecretType parses a string into validated SecretType.
func ParseSecretType(s string) (SecretType, error) {
	st := SecretType(strings.ToLower(strings.TrimSpace(s)))
	if !st.IsValid() {
		return "", fmt.Errorf("%w: unsupported secret type %q", ErrInvalidInput, s)
	}

	return st, nil
}

// CredentialsData holds a login and password pair.
type CredentialsData struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

// Validate checks that credentials fields are non-empty.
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

// Textdata holds arbitrary user text data.
type TextData struct {
	Content string `json:"content"`
}

// Validate checks that text content is non-empty.
func (t *TextData) Validate() error {
	if t == nil {
		return fmt.Errorf("%w: text data is required", ErrInvalidInput)
	}

	if t.Content == "" {
		return fmt.Errorf("%w: text content is required", ErrInvalidInput)
	}

	return nil
}

// BinaryData holds arbitrary binary data and optional original filename.
type BinaryData struct {
	Filename string `json:"filename,omitempty"`
	Data     []byte `json:"data"`
}

// Validate checks that binary data is non-empty.
func (b *BinaryData) Validate() error {
	if b == nil {
		return fmt.Errorf("%w: binary data is required", ErrInvalidInput)
	}

	if len(b.Data) == 0 {
		return fmt.Errorf("%w: binary data bytes are required", ErrInvalidInput)
	}

	return nil
}

// CardData holds bank card information.
type CardData struct {
	Number string `json:"number"`
	Holder string `json:"holder"`
	Expiry string `json:"expiry"`
	CVV    string `json:"cvv"`
}

// Validate checks bank card fields for required presence and format.
// Spaces and hyphens are stripped from Number before length/digit validation.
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

// SecretPayload is the plaintext envelope encrypted by the client before upload
// and decrypted after download. It bundles exactly one typed secret payload
// together with arbitrary text metadata.
type SecretPayload struct {
	Type        SecretType        `json:"type"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Credentials *CredentialsData  `json:"credentials,omitempty"`
	Text        *TextData         `json:"text,omitempty"`
	Binary      *BinaryData       `json:"binary,omitempty"`
	Card        *CardData         `json:"card,omitempty"`
}

// NewCredentialsPayload constructs a validated SecretPayload for a login/password pair.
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

// NewTextPayload constructs a validated SecretPayload for arbitrary text data.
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

// NewBinaryPayload constructs a validated SecretPayload for arbitrary binary data.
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

// NewCardPayload constructs a validated SecretPayload for bank card details.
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

// Validate ensures the payload has a valid Type, contains the matching types data,
// has no extraneous typed data populated,a nd has no empty metadata keys.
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

// Marshal validates and serializes the SecretPayload to JSON bytes.
func (p *SecretPayload) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}

	return json.Marshal(p)
}

// UnmarchalSecretPayload deserializes JSON bytes into a SecretPayload and validates it.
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

// SecretRecord represents an encrypted secret persisted on the server.
// CipherText contains the client-encrypted SecretPayload.
type SecretRecord struct {
	ID         string     `json:"id"`
	OwnerID    string     `json:"owner_id"`
	Type       SecretType `json:"type"`
	CipherText []byte     `json:"ciphertext"`
	Version    int64      `json:"version"`
	UpdatedAt  time.Time  `json:"updated_at"`
	Deleted    bool       `json:"deleted"`
}

// Validate checks that a SecretRecord has a valid type, non-empty ciphertext (unless deleted),
// and a positive version number.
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
