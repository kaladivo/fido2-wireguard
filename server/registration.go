package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type registration struct {
	Device     string          `json:"device"`
	Nonce      string          `json:"nonce"`
	Credential json.RawMessage `json:"credential"`
}

func (s *service) verifyRegistration(session *webauthn.SessionData, raw json.RawMessage, trezor bool) (*webauthn.Credential, error) {
	att, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil, errors.New("malformed registration")
	}
	key, err := s.auth.CreateCredential(s.owner, *session, att)
	if err != nil || key.Flags.BackupEligible || !bytes.Equal(key.ID, att.RawID) || att.ID != b64.EncodeToString(key.ID) {
		return nil, errors.New("invalid or backup-eligible credential")
	}
	if trezor {
		err = verifyTrezor(att.Response.AttestationObject)
	} else {
		err = verifyYubico(att.Response.AttestationObject)
	}
	if err != nil {
		return nil, errors.New("unexpected security key attestation")
	}
	return key, nil
}

func (s *service) saveKey(key *webauthn.Credential, add bool) error {
	owner := s.owner
	owner.Keys = slices.Clone(owner.Keys)
	index := slices.IndexFunc(owner.Keys, func(k webauthn.Credential) bool { return bytes.Equal(key.ID, k.ID) })
	if add {
		if index >= 0 {
			return errors.New("credential already registered")
		}
		owner.Keys = append(owner.Keys, *key)
	} else {
		if index < 0 {
			return errors.New("unknown credential")
		}
		owner.Keys[index] = *key
	}
	data, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	if err = os.WriteFile(accountFile+".new", data, 0600); err != nil {
		return err
	}
	if err = os.Rename(accountFile+".new", accountFile); err != nil {
		return err
	}
	s.owner = owner
	if add {
		os.Remove(enrollmentFile)
	}
	return nil
}

// An offline signature proves possession at creation. The operator's independently
// verified fingerprint authorizes the import. Logins still use fresh server challenges.
func (s *service) importKey(data []byte, fingerprint string) error {
	var reg registration
	if json.Unmarshal(data, &reg) != nil || (reg.Device != "trezor" && reg.Device != "yubikey") {
		return errors.New("invalid registration file")
	}
	if fingerprint != fmt.Sprintf("%s:%x", reg.Device, sha256.Sum256(data)) {
		return errors.New("registration fingerprint mismatch")
	}
	nonce, err := b64.DecodeString(reg.Nonce)
	if err != nil || len(nonce) != 32 || b64.EncodeToString(nonce) != reg.Nonce {
		return errors.New("invalid registration nonce")
	}
	challenge := sha256.Sum256([]byte("fidovpn/add-key/v1:" + reg.Device + ":" + reg.Nonce))
	_, session, err := s.auth.BeginRegistration(s.owner, func(opts *protocol.PublicKeyCredentialCreationOptions) error {
		opts.Challenge = challenge[:]
		return nil
	})
	if err != nil {
		return err
	}
	key, err := s.verifyRegistration(session, reg.Credential, reg.Device == "trezor")
	if err != nil {
		return err
	}
	return s.saveKey(key, true)
}

func (s *service) addKey(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	if err != nil {
		http.Error(w, "invalid registration size", 400)
		return
	}
	s.Lock()
	defer s.Unlock()
	if err := s.importKey(data, r.Header.Get("X-Fingerprint")); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	fmt.Fprintf(w, "Key added. Total registered keys: %d\n", len(s.owner.Keys))
}

// Only the local administrator can reach this socket in the private state directory.
func (s *service) serveAdmin() error {
	if err := os.Remove("admin.sock"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", "admin.sock")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-key", s.addKey)
	server := &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	return server.Serve(listener)
}
