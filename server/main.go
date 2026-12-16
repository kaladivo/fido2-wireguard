package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var domain = "vpn.example.com"

const accountFile = "account.json"
const enrollmentFile = "enroll.sha256"

var b64 = base64.RawURLEncoding

type account struct {
	ID   []byte
	Keys []webauthn.Credential
}

func (a account) WebAuthnID() []byte          { return a.ID }
func (a account) WebAuthnName() string        { return "fidovpn" }
func (a account) WebAuthnDisplayName() string { return "FIDO VPN" }
func (a account) WebAuthnCredentials() []webauthn.Credential {
	return a.Keys
}

type challenge struct {
	session *webauthn.SessionData
	peer    string
	digest  string
	trezor  bool
}

type service struct {
	sync.Mutex
	auth            *webauthn.WebAuthn
	owner           account
	pending         map[string]challenge
	network         gateway
	disconnectToken string
}

type request struct {
	ID              string          `json:"id"`
	Token           string          `json:"token"`
	PublicKey       string          `json:"publicKey"`
	Credential      json.RawMessage `json:"credential"`
	DisconnectToken string          `json:"disconnectToken"`
}

type response map[string]any

func randomID() []byte { b := make([]byte, 32); rand.Read(b); return b }

func newService(network gateway) (*service, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID: domain, RPDisplayName: "FIDO VPN", RPOrigins: []string{"https://" + domain},
		AttestationPreference: protocol.PreferDirectAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.CrossPlatform,
			UserVerification:        protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, err
	}
	s := &service{auth: wa, pending: make(map[string]challenge), network: network}
	data, err := os.ReadFile(accountFile)
	if errors.Is(err, os.ErrNotExist) {
		s.owner.ID = randomID()
	} else if err != nil {
		return nil, err
	} else {
		var saved struct {
			account
			Key *webauthn.Credential // original single-key format
		}
		if err = json.Unmarshal(data, &saved); err != nil || len(saved.ID) != 32 {
			return nil, errors.New("invalid account")
		}
		if saved.Key != nil {
			saved.Keys = append(saved.Keys, *saved.Key)
		}
		if len(saved.Keys) == 0 {
			return nil, errors.New("missing enrolled credential")
		}
		s.owner = saved.account
	}
	return s, nil
}

func enrollmentValid(digest string) bool {
	info, err := os.Stat(enrollmentFile)
	if err != nil || time.Since(info.ModTime()) >= 10*time.Minute || len(digest) != 64 {
		return false
	}
	saved, err := os.ReadFile(enrollmentFile)
	return err == nil && subtle.ConstantTimeCompare(bytes.TrimSpace(saved), []byte(digest)) == 1
}

func validPeer(publicKey string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(publicKey)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != publicKey {
		return false
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	_, err = probe.ECDH(peer)
	return err == nil
}

func (s *service) start(req request, enroll bool) (int, response) {
	var c challenge
	var err error
	var credentialIDs []string
	if enroll {
		sum := sha256.Sum256([]byte(req.Token))
		c.digest = hex.EncodeToString(sum[:])
		if len(s.owner.Keys) > 0 || req.Token == "" || !enrollmentValid(c.digest) {
			return 403, response{"error": "Enrollment closed or token expired."}
		}
		// The operator-issued token digest covers its device prefix.
		c.trezor = strings.HasPrefix(req.Token, "trezor:")
		_, c.session, err = s.auth.BeginRegistration(s.owner)
	} else {
		if len(s.owner.Keys) == 0 {
			return 409, response{"error": "Enroll a security key first."}
		}
		if !validPeer(req.PublicKey) {
			return 400, response{"error": "Invalid WireGuard public key."}
		}
		c.peer = req.PublicKey
		for _, key := range s.owner.Keys {
			credentialIDs = append(credentialIDs, b64.EncodeToString(key.ID))
		}
		_, c.session, err = s.auth.BeginLogin(s.owner, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return failure(err)
	}
	now := time.Now()
	for id, p := range s.pending {
		if !now.Before(p.session.Expires) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= 512 {
		return 429, response{"error": "Too many pending challenges."}
	}
	c.session.Expires = now.Add(90 * time.Second)
	id := b64.EncodeToString(randomID())
	s.pending[id] = c
	result := response{"id": id, "challenge": c.session.Challenge, "userId": b64.EncodeToString(s.owner.ID)}
	if !enroll {
		result["credentialId"] = credentialIDs[0]
		result["credentialIds"] = credentialIDs
	}
	return 200, result
}

func (s *service) finish(req request, enroll bool) (int, response) {
	c, found := s.pending[req.ID]
	delete(s.pending, req.ID)
	if !found || (c.peer == "") != enroll || !time.Now().Before(c.session.Expires) {
		return 403, response{"error": "Invalid or expired challenge."}
	}
	var key *webauthn.Credential
	var err error
	if enroll {
		if len(s.owner.Keys) > 0 || !enrollmentValid(c.digest) {
			return 403, response{"error": "Enrollment closed or token expired."}
		}
		key, err = s.verifyRegistration(c.session, req.Credential, c.trezor)
	} else {
		assertion, parseErr := protocol.ParseCredentialRequestResponseBytes(req.Credential)
		if parseErr != nil {
			return 400, response{"error": "Malformed assertion."}
		}
		key, err = s.auth.ValidateLogin(s.owner, *c.session, assertion)
	}
	if err != nil || key == nil || key.Flags.BackupEligible || key.Authenticator.CloneWarning {
		return 403, response{"error": "Security key verification failed. Confirm the request with the correct device."}
	}
	if err = s.saveKey(key, enroll); err != nil {
		return failure(err)
	}
	if enroll {
		return 200, response{"ok": true}
	}
	if err = s.network.grant(c.peer); err != nil {
		return failure(err)
	}
	token := b64.EncodeToString(randomID())
	s.disconnectToken = token
	time.AfterFunc(lifetime, func() {
		s.Lock()
		defer s.Unlock()
		if token == s.disconnectToken {
			if err := s.network.revoke(); err != nil {
				log.Print(err)
			}
			s.disconnectToken = ""
		}
	})
	return 200, response{
		"address": peerIP + "/32", "allowedIPs": "10.203.0.1/32", "serverPublicKey": s.network.publicKey(),
		"expiresAt": time.Now().Add(lifetime).Unix(),
		"ttl":       int(lifetime.Seconds()), "disconnectToken": token,
	}
}

func failure(err error) (int, response) {
	log.Print(err)
	return 500, response{"error": "VPN service unavailable."}
}

func (s *service) handle(path string, req request) (int, response) {
	s.Lock()
	defer s.Unlock()
	switch path {
	case "/v1/status":
		return 200, response{"enrolled": len(s.owner.Keys) > 0, "keyCount": len(s.owner.Keys)}
	case "/v1/enroll/start":
		return s.start(req, true)
	case "/v1/enroll/finish":
		return s.finish(req, true)
	case "/v1/connect/start":
		return s.start(req, false)
	case "/v1/connect/finish":
		return s.finish(req, false)
	case "/v1/disconnect":
		if req.DisconnectToken == "" || subtle.ConstantTimeCompare([]byte(req.DisconnectToken), []byte(s.disconnectToken)) != 1 {
			return 403, response{"error": "Invalid disconnect token."}
		}
		if err := s.network.revoke(); err != nil {
			return failure(err)
		}
		s.disconnectToken = ""
		return 200, response{"ok": true}
	}
	return 404, response{"error": "Unknown endpoint."}
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	var req request
	switch {
	case r.Method == "GET" && r.URL.Path == "/v1/status":
	case r.Method == "POST" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json"):
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
		if err != nil || json.Unmarshal(body, &req) != nil {
			http.Error(w, `{"error":"Invalid JSON."}`, 400)
			return
		}
	default:
		http.Error(w, `{"error":"Expected JSON POST."}`, 405)
		return
	}
	code, result := s.handle(r.URL.Path, req)
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(result)
}

func main() {
	domain = os.Getenv("FIDOVPN_DOMAIN")
	if !strings.Contains(domain, ".") || strings.ContainsAny(domain, "/: @") {
		log.Fatal("set FIDOVPN_DOMAIN to the gateway DNS name")
	}
	network, err := newWireGuard()
	if err != nil {
		log.Fatal(err)
	}
	if err := network.revoke(); err != nil {
		log.Fatal(err)
	}
	s, err := newService(network)
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(s.serveAdmin()) }()
	server := &http.Server{Addr: "127.0.0.1:8787", Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(server.ListenAndServe())
}
