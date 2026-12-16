package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// A test-only credential for exercising signed requests without attaching a USB key.
type testKey struct {
	id     []byte
	signer *ecdsa.PrivateKey
	self   bool
	aaguid [16]byte
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{id: randomID(), signer: key}
}

func (key testKey) respond(t *testing.T, challenge string, registration bool, flags byte) map[string]any {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	kind := "webauthn.get"
	if registration {
		kind = "webauthn.create"
		flags |= 0x40
	}
	client, err := json.Marshal(map[string]string{"type": kind, "challenge": challenge, "origin": "https://" + domain})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(client)
	rp := sha256.Sum256([]byte(domain))
	data := append(rp[:], flags, 0, 0, 0, 2)
	signer := key.signer
	if registration {
		data[36] = 1
		data = append(data, key.aaguid[:]...)
		data = append(data, 0, byte(len(key.id)))
		data = append(data, key.id...)
		point := key.signer.PublicKey
		cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point.X.FillBytes(make([]byte, 32)), -3: point.Y.FillBytes(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, cose...)
		if !key.self {
			signer = newTestKey(t).signer
		}
	}
	digest := sha256.Sum256(append(data, hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	response := map[string]string{"clientDataJSON": encode(client)}
	if registration {
		stmt := map[string]any{"alg": -7, "sig": sig}
		if !key.self {
			cert := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject: pkix.Name{
					Country: []string{"US"}, Organization: []string{"Test fixture"},
					OrganizationalUnit: []string{"Authenticator Attestation"},
					CommonName:         "Test authenticator",
				},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
			}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, &signer.PublicKey, signer)
			if err != nil {
				t.Fatal(err)
			}
			stmt["x5c"] = [][]byte{der}
		}
		att, err := cbor.Marshal(map[string]any{"fmt": "packed", "authData": data, "attStmt": stmt})
		if err != nil {
			t.Fatal(err)
		}
		response["attestationObject"] = encode(att)
	} else {
		response["authenticatorData"] = encode(data)
		response["signature"] = encode(sig)
	}
	return map[string]any{"id": encode(key.id), "rawId": encode(key.id), "type": "public-key", "response": response}
}

type testGateway struct{ peer string }

func (g *testGateway) grant(peer string) error { g.peer = peer; return nil }
func (g *testGateway) revoke() error           { g.peer = ""; return nil }
func (g *testGateway) publicKey() string       { return base64.StdEncoding.EncodeToString(randomID()) }

func TestCeremony(t *testing.T) {
	t.Chdir(t.TempDir())
	net := &testGateway{}
	s, err := newService(net)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, body map[string]any, status int) map[string]any {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/v1/"+path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s status %d want %d: %s", path, w.Code, status, w.Body.String())
		}
		var data map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	token := "operator test token"
	issue := func(token string) {
		t.Helper()
		sum := sha256.Sum256([]byte(token))
		if err := os.WriteFile(enrollmentFile, []byte(hex.EncodeToString(sum[:])), 0600); err != nil {
			t.Fatal(err)
		}
	}
	issue(token)
	key := newTestKey(t)
	start := map[string]any{"token": token}
	post("enroll/start", map[string]any{"token": "wrong"}, 403)
	enroll := func(flags byte, status int) {
		t.Helper()
		c := post("enroll/start", start, 200)
		att := key.respond(t, c["challenge"].(string), true, flags)
		post("enroll/finish", map[string]any{"id": c["id"], "credential": att}, status)
	}
	enroll(5, 403) // Untrusted certificate.
	key.self = true
	trezorID := sha256.Sum256([]byte("TREZOR 2"))
	copy(key.aaguid[:], trezorID[:16])
	enroll(5, 403) // A normal YubiKey enrollment code cannot enable Trezor mode.
	token = "trezor:" + token
	start["token"] = token
	post("enroll/start", start, 403)
	issue(token)
	key.self = false
	enroll(5, 403) // No fallback from an untrusted x5c chain.
	key.self = true
	key.aaguid[0] ^= 1
	enroll(5, 403)
	key.aaguid[0] ^= 1
	enroll(1, 403)   // No user verification.
	enroll(4, 403)   // No user presence.
	enroll(5|8, 403) // Backup-eligible passkey.
	c := post("enroll/start", start, 200)
	bad := key.respond(t, "wrong challenge", true, 5)
	post("enroll/finish", map[string]any{"id": c["id"], "credential": bad}, 403)
	enroll(5, 200)
	if net.peer != "" {
		t.Fatal("enrollment granted network access")
	}
	post("enroll/start", start, 403)
	// Verify that the persisted credential works after the daemon restarts.
	s, err = newService(net)
	if err != nil {
		t.Fatal(err)
	}
	peer := base64.StdEncoding.EncodeToString(randomID())
	connect := func(flags byte) map[string]any {
		t.Helper()
		c := post("connect/start", map[string]any{"publicKey": peer}, 200)
		return map[string]any{"id": c["id"], "credential": key.respond(t, c["challenge"].(string), false, flags)}
	}
	post("connect/finish", connect(1), 403)
	post("connect/finish", connect(4), 403)
	expired := connect(5)
	s.pending[expired["id"].(string)].session.Expires = time.Now().Add(-time.Second)
	post("connect/finish", expired, 403)
	swapped := connect(5)
	swapped["id"] = connect(5)["id"]
	post("connect/finish", swapped, 403)
	if net.peer != "" {
		t.Fatal("invalid challenge or missing user verification/presence granted access")
	}
	valid := connect(5)
	result := post("connect/finish", valid, 200)
	if net.peer != peer || result["ttl"] != float64(300) {
		t.Fatal("wrong peer or grant duration")
	}
	post("connect/finish", valid, 403)
	post("disconnect", map[string]any{"disconnectToken": "wrong"}, 403)
	if net.peer != peer {
		t.Fatal("invalid token revoked access")
	}
	post("disconnect", map[string]any{"disconnectToken": result["disconnectToken"]}, 200)
	if net.peer != "" {
		t.Fatal("peer still authorized")
	}
}
