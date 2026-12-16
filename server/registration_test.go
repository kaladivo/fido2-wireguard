package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
)

func encodeJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func offlineKey(t *testing.T, flags byte) (testKey, registration) {
	t.Helper()
	key := newTestKey(t)
	key.self = true
	model := sha256.Sum256([]byte("TREZOR 2"))
	copy(key.aaguid[:], model[:16])
	// Same test vector as the Swift client.
	const nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const challenge = "qZd0tDhYpBGthDb8dQuofceQ68dS5QzhHjHxelfmPy0"
	att := key.respond(t, challenge, true, flags)
	return key, registration{Device: "trezor", Nonce: nonce, Credential: encodeJSON(t, att)}
}

func TestOfflineKeys(t *testing.T) {
	t.Chdir(t.TempDir())
	net := &testGateway{}
	load := func() *service {
		t.Helper()
		s, err := newService(net)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := load()
	add := func(reg registration, fingerprint string, want int) {
		t.Helper()
		data := encodeJSON(t, reg)
		if fingerprint == "" {
			fingerprint = fmt.Sprintf("%s:%x", reg.Device, sha256.Sum256(data))
		}
		r := httptest.NewRequest("POST", "/add-key", bytes.NewReader(data))
		r.Header.Set("X-Fingerprint", fingerprint)
		w := httptest.NewRecorder()
		s.addKey(w, r)
		if w.Code != want {
			t.Fatalf("add-key status %d want %d: %s", w.Code, want, w.Body)
		}
	}
	first, reg := offlineKey(t, 5)
	for _, path := range []string{"/add-key", "/v1/add-key"} {
		r := httptest.NewRequest("POST", path, bytes.NewReader(encodeJSON(t, reg)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatalf("public endpoint %s status %d", path, w.Code)
		}
	}
	add(reg, "wrong", 400)
	tampered := reg
	tampered.Nonce = b64.EncodeToString(randomID())
	add(tampered, "", 400)
	tampered = reg
	tampered.Device = "yubikey"
	add(tampered, "", 400)
	_, noUV := offlineKey(t, 1)
	add(noUV, "", 400)
	if len(s.owner.Keys) != 0 {
		t.Fatal("invalid import changed account")
	}
	add(reg, "", 200)
	if net.peer != "" {
		t.Fatal("key import granted network access")
	}

	// Simulate upgrading a gateway with a single enrolled key.
	legacy := encodeJSON(t, map[string]any{"ID": s.owner.ID, "Key": s.owner.Keys[0]})
	if err := os.WriteFile(accountFile, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	id := s.owner.ID
	s = load()
	second, backup := offlineKey(t, 5)
	add(backup, "", 200)
	s = load()
	want := []string{b64.EncodeToString(first.id), b64.EncodeToString(second.id)}
	if !bytes.Equal(id, s.owner.ID) || len(s.owner.Keys) != 2 {
		t.Fatal("failed to preserve existing account")
	}
	for i, k := range []testKey{second, first} {
		peer := base64.StdEncoding.EncodeToString(randomID())
		code, c := s.handle("/v1/connect/start", request{PublicKey: peer})
		if code != 200 || c["credentialId"] != want[0] || !slices.Equal(c["credentialIds"].([]string), want) {
			t.Fatal("wrong credential list")
		}
		signed := k.respond(t, c["challenge"].(string), false, 5)
		code, result := s.handle("/v1/connect/finish", request{ID: c["id"].(string), Credential: encodeJSON(t, signed)})
		if code != 200 || net.peer != peer || result["ttl"] != 300 {
			t.Fatalf("login %d failed: %v", i, result["error"])
		}
		add(backup, "", 400)
		if i == 1 {
			_, third := offlineKey(t, 5)
			add(third, "", 200)
		}
		if net.peer != peer || s.disconnectToken != result["disconnectToken"] {
			t.Fatal("import interrupted the active session")
		}
		s.handle("/v1/disconnect", request{DisconnectToken: result["disconnectToken"].(string)})
		s = load()
		if s.owner.Keys[0].Authenticator.SignCount != uint32(1+i) || s.owner.Keys[1].Authenticator.SignCount != 2 || len(s.owner.Keys) != 2+i {
			t.Fatal("import or login changed an unrelated key or signature counter")
		}
	}
}
