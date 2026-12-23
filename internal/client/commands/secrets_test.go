package commands

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/client/api"
	"github.com/paveltovchigrechko/goph-keeper/internal/client/config"
	"github.com/paveltovchigrechko/goph-keeper/internal/domain"
)

type memSecretServer struct {
	mu      sync.Mutex
	secrets map[string]api.Secret
	seq     int
}

func newMemSecretServer(t *testing.T) *httptest.Server {
	t.Helper()
	m := &memSecretServer{secrets: make(map[string]api.Secret)}
	srv := httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(srv.Close)

	return srv
}

func (m *memSecretServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/salt" {
		writeJSON(w, http.StatusOK, map[string][]byte{"kdf_salt": []byte(testSalt)})
	}
	if r.Header.Get("Authorization") != "Bearer valid-token" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/secrets":
		var req struct {
			Type       domain.SecretType `json:"type"`
			Ciphertext []byte            `json:"ciphertext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
			return
		}
		m.seq++
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", m.seq)
		rec := api.Secret{
			ID:         id,
			Type:       req.Type,
			Ciphertext: append([]byte(nil), req.Ciphertext...),
			Version:    1,
			UpdatedAt:  time.Now().UTC(),
		}
		m.secrets[id] = rec
		writeJSON(w, http.StatusCreated, rec)

	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/secrets":
		sinceRaw := r.URL.Query().Get("since")
		var since time.Time

		if sinceRaw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, sinceRaw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad since"})
				return
			}

			since = parsed
		}
		var out []api.Secret
		for _, rec := range m.secrets {
			if sinceRaw == "" && rec.Deleted {
				continue
			}
			if sinceRaw != "" && !rec.UpdatedAt.After(since) {
				continue
			}
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, map[string]any{"secrets": out})

	case strings.HasPrefix(r.URL.Path, "/api/v1/secrets/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/")
		rec, ok := m.secrets[id]
		if !ok || rec.Deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, rec)
		case http.MethodPut:
			var req struct {
				Type       domain.SecretType `json:"type"`
				Ciphertext []byte            `json:"ciphertext"`
				Version    int64             `json:"version"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Version != rec.Version {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "version conflict"})
				return
			}
			rec.Type = req.Type
			rec.Ciphertext = append([]byte(nil), req.Ciphertext...)
			rec.Version++
			rec.UpdatedAt = time.Now().UTC()
			m.secrets[id] = rec
			writeJSON(w, http.StatusOK, rec)
		case http.MethodDelete:
			ver, err := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
			if err != nil || ver < 1 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad version"})
				return
			}
			if ver != rec.Version {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "version conflict"})
				return
			}
			rec.Deleted = true
			rec.Ciphertext = nil
			rec.Version++
			rec.UpdatedAt = time.Now().UTC()
			m.secrets[id] = rec
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		http.NotFound(w, r)
	}
}

func seedLoggedInHarness(t *testing.T, serverURL string, passwords ...string) *harness {
	t.Helper()
	h := newHarness(t, nil, passwords)
	err := config.NewStore(h.configPath).Save(config.Config{
		ServerURL: serverURL,
		Login:     "alice",
		UserID:    "user-1",
		Token:     "valid-token",
		KDFSalt:   []byte(testSalt),
	})
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return h
}

func extractSecretID(t *testing.T, output string) string {
	t.Helper()
	for _, field := range strings.Fields(output) {
		if strings.HasPrefix(field, "00000000-0000-4000-8000-") {
			return field
		}
	}
	t.Fatalf("could not find secret ID in output: %q", output)
	return ""
}

func TestAddGetListSyncUpdateDeleteAllTypes(t *testing.T) {
	srv := newMemSecretServer(t)

	h := seedLoggedInHarness(t, srv.URL,
		"s3cr3t-pw", testPassword, // add credentials
		"new-s3cr3t-pw", testPassword, // update credentials without --password
		testPassword,      // get ceredentials
		testPassword,      // add text
		testPassword,      // update text
		testPassword,      // update text stale version
		testPassword,      // add binary
		testPassword,      // get binary
		testPassword,      // add card
		testPassword,      // get card
		"wrong-master-pw", // get card with wrong master password
	)
	if err := h.run("add", "credentials", "--login", "alice@example.com", "--meta", "site=example.com"); err != nil {
		t.Fatalf("add credentials failed: %v", err)
	}
	credID := extractSecretID(t, h.out.String())

	h.out.Reset()
	if err := h.run("update", credID, "--login", "alice@example.com", "--meta", "site=example.com"); err != nil {
		t.Fatalf("update credentials failed: %v", err)
	}

	h.out.Reset()
	if err := h.run("get", credID); err != nil {
		t.Fatalf("get credentials failed: %v", err)
	}
	for _, want := range []string{"Login: alice@example.com", "Password: new-s3cr3t-pw", "site: example.com"} {
		if !strings.Contains(h.out.String(), want) {
			t.Fatalf("expected %q in get output:\n%s", want, h.out.String())
		}
	}

	// 2. Add text + update + conflict check.
	h.out.Reset()
	if err := h.run("add", "text", "--content", "initial note", "--meta", "tag=work"); err != nil {
		t.Fatalf("add text failed: %v", err)
	}
	textID := extractSecretID(t, h.out.String())

	h.out.Reset()
	if err := h.run("update", textID, "--content", "updated note", "--meta", "tag=personal"); err != nil {
		t.Fatalf("update text failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "version 2") {
		t.Fatalf("expected version 2 in update output: %s", h.out.String())
	}

	// Explicit stale --version triggers 409 conflict message.
	if err := h.run("update", textID, "--version", "1", "--content", "stale"); err == nil || !strings.Contains(err.Error(), "version conflict") {
		t.Fatalf("expected version conflict error, got %v", err)
	}

	// 3. Add binary from file + get with --out.
	binSrc := filepath.Join(t.TempDir(), "key.bin")
	binBytes := []byte{0x00, 0x01, 0xFE, 0xFF, 0x42}
	if err := os.WriteFile(binSrc, binBytes, 0o600); err != nil {
		t.Fatalf("write temp binary: %v", err)
	}
	h.out.Reset()
	if err := h.run("add", "binary", "--file", binSrc, "--meta", "kind=ssh"); err != nil {
		t.Fatalf("add binary failed: %v", err)
	}
	binID := extractSecretID(t, h.out.String())

	binDst := filepath.Join(t.TempDir(), "out.bin")
	h.out.Reset()
	if err := h.run("get", binID, "--out", binDst); err != nil {
		t.Fatalf("get binary failed: %v", err)
	}
	gotBytes, err := os.ReadFile(binDst)
	if err != nil || !bytes.Equal(gotBytes, binBytes) {
		t.Fatalf("decrypted binary mismatch: got=%x err=%v", gotBytes, err)
	}

	// 4. Add card + get.
	h.out.Reset()
	if err := h.run("add", "card", "--number", "4111 1111 1111 1111", "--holder", "ALICE", "--expiry", "12/29", "--cvv", "123", "--meta", "bank=Acme"); err != nil {
		t.Fatalf("add card failed: %v", err)
	}
	cardID := extractSecretID(t, h.out.String())

	h.out.Reset()
	if err := h.run("get", cardID); err != nil {
		t.Fatalf("get card failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "Holder: ALICE") || !strings.Contains(h.out.String(), "bank: Acme") {
		t.Fatalf("unexpected card output:\n%s", h.out.String())
	}
	if err := h.run("get", cardID); err == nil || !strings.Contains(err.Error(), "decrypt secret") {
		t.Fatalf("expected decrypt failure with wrong master password, got %v", err)
	}

	// 5. List and sync alias.
	h.out.Reset()
	if err := h.run("sync"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	for _, id := range []string{credID, textID, binID, cardID} {
		if !strings.Contains(h.out.String(), id) {
			t.Fatalf("expected %s in sync output:\n%s", id, h.out.String())
		}
	}

	// 6. Delete with stale version conflicts; delete with current version succeeds and appears in --since sync.
	if err := h.run("delete", textID, "--version", "1"); err == nil || !strings.Contains(err.Error(), "version conflict") {
		t.Fatalf("expected version conflict on stale delete, got %v", err)
	}
	h.out.Reset()
	if err := h.run("delete", textID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "Deleted secret "+textID) {
		t.Fatalf("unexpected delete output: %s", h.out.String())
	}

	h.out.Reset()
	if err := h.run("sync", "--since", "2020-01-01T00:00:00Z"); err != nil {
		t.Fatalf("sync --since failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "deleted") {
		t.Fatalf("expected deleted status in sync --since output:\n%s", h.out.String())
	}
}

func TestSecretCommandsRequireLoginAndValidFlags(t *testing.T) {
	// Not logged in.
	h := newHarness(t, nil, nil)
	if err := h.run("list"); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("expected not logged in error, got %v", err)
	}

	// Logged in without login name in config cannot fetch salt.
	srv := newMemSecretServer(t)
	h = newHarness(t, nil, nil)
	_ = config.NewStore(h.configPath).Save(config.Config{ServerURL: srv.URL, Token: "valid-token"})
	if err := h.run("add", "text", "--content", "hi"); err == nil || !strings.Contains(err.Error(), "missing login") {
		t.Fatalf("expected missing login error, got %v", err)
	}

	// Invalid --meta format.
	h = seedLoggedInHarness(t, srv.URL)
	if err := h.run("add", "text", "--content", "hi", "--meta", "no-equals"); err == nil || !strings.Contains(err.Error(), "expected key=value") {
		t.Fatalf("expected invalid --meta error, got %v", err)
	}

	// Invalid --since timestamp.
	if err := h.run("list", "--since", "not-a-time"); err == nil {
		t.Fatalf("expected invalid --since error")
	}

	bigFile := filepath.Join(t.TempDir(), "too-big.bin")
	f, err := os.Create(bigFile)
	if err != nil {
		t.Fatalf("create big file: %v", err)
	}

	if err := f.Truncate(MaxBinaryFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate big file: %v", err)
	}
	_ = f.Close()

	if err := h.run("add", "binary", "--file", bigFile); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized binary file error, got %v", err)
	}
}

func TestListIsCompleteAfterSingleRecordCaching(t *testing.T) {
	srv := newMemSecretServer(t)
	other := seedLoggedInHarness(t, srv.URL, testPassword, testPassword, testPassword)

	add := func(h *harness, content string) string {
		t.Helper()
		h.out.Reset()
		if err := h.run("add", "text", "--content", content); err != nil {
			t.Fatalf("add %q failed: %v", content, err)
		}
		return extractSecretID(t, h.out.String())
	}
	assertListed := func(h *harness, present, absent []string) {
		t.Helper()
		h.out.Reset()
		if err := h.run("list"); err != nil {
			t.Fatalf("list failed: %v", err)
		}
		for _, id := range present {
			if !strings.Contains(h.out.String(), id) {
				t.Fatalf("expected %s in list output:\n%s", id, h.out.String())
			}
		}
		for _, id := range absent {
			if strings.Contains(h.out.String(), id) {
				t.Fatalf("unexpected %s in list output:\n%s", id, h.out.String())
			}
		}
	}

	oldID := add(other, "old")
	newID := add(other, "new")

	// A fresh client that caches only the newest secret must still list older ones.
	getter := seedLoggedInHarness(t, srv.URL, testPassword)
	if err := getter.run("get", newID); err != nil {
		t.Fatalf("get failed: %v", err)
	}
	assertListed(getter, []string{oldID, newID}, nil)

	// The same holds when the only cached secret was just added.
	adder := seedLoggedInHarness(t, srv.URL, testPassword, testPassword)
	addedID := add(adder, "added")
	assertListed(adder, []string{oldID, newID, addedID}, nil)

	// An add must not hide another client's earlier change from the next incremental sync.
	remoteID := add(other, "remote")
	localID := add(adder, "local")
	assertListed(adder, []string{oldID, newID, addedID, remoteID, localID}, nil)

	// A full download drops a cached secret that was deleted by another client.
	stale := seedLoggedInHarness(t, srv.URL, testPassword)
	if err := stale.run("get", newID); err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if err := other.run("delete", newID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	assertListed(stale, []string{oldID, addedID, remoteID, localID}, []string{newID})

	// Incremental sync applies the same deletion through its tombstone.
	assertListed(adder, []string{oldID, addedID, remoteID, localID}, []string{newID})

	// Explicit sync -- since updates the local cache including deleted records for offline reads.
	if err := other.run("delete", remoteID); err != nil {
		t.Fatalf("delete remoteID failed: %v", err)
	}

	if err := adder.run("sync", "--since", "2020-01-01T00:00:00Z"); err != nil {
		t.Fatalf("sync --since failed: %v", err)
	}

	adder.out.Reset()
	if err := adder.run("list", "--offline"); err != nil {
		t.Fatalf("list --offline after sync --since failed: %v", err)
	}

	if strings.Contains(adder.out.String(), remoteID) {
		t.Fatalf("expected deleted %s to be removed from local cache after sync --since:\n%s", remoteID, adder.out.String())
	}
}

func TestOfflineCacheFallbackAndFlag(t *testing.T) {
	srv := newMemSecretServer(t)
	h := seedLoggedInHarness(t, srv.URL,
		testPassword, // add text
		testPassword, // get while server is down (fallback)
		testPassword, // get --offline
	)

	if err := h.run("add", "text", "--content", "offline secret", "--meta", "env=local"); err != nil {
		t.Fatalf("add text failed: %v", err)
	}
	id := extractSecretID(t, h.out.String())

	// Sync while online, then shut down the server to simulate going offline.
	if err := h.run("sync"); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	srv.Close()

	// Automatic fallback on list when server is unreachable.
	h.out.Reset()
	if err := h.run("list"); err != nil {
		t.Fatalf("offline fallback list failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "offline") || !strings.Contains(h.out.String(), id) {
		t.Fatalf("expected cached secret in offline list output:\n%s", h.out.String())
	}

	// Automatic fallback on get when server is unreachable.
	h.out.Reset()
	if err := h.run("get", id); err != nil {
		t.Fatalf("offline fallback get failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "Content: offline secret") {
		t.Fatalf("expected decrypted content from cache:\n%s", h.out.String())
	}

	// Explicit --offline flag on list and get.
	h.out.Reset()
	if err := h.run("list", "--offline"); err != nil {
		t.Fatalf("list --offline failed: %v", err)
	}
	if !strings.Contains(h.out.String(), id) {
		t.Fatalf("expected %s in list --offline output:\n%s", id, h.out.String())
	}

	h.out.Reset()
	if err := h.run("get", "--offline", id); err != nil {
		t.Fatalf("get --offline failed: %v", err)
	}
	if !strings.Contains(h.out.String(), "Content: offline secret") {
		t.Fatalf("expected decrypted content in get --offline:\n%s", h.out.String())
	}
}
