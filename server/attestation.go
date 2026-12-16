package main

import (
	"crypto/x509"
	"embed"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
)

// Public roots and FIDO intermediates from https://developers.yubico.com/U2F/Attestation_and_Metadata/.
//
//go:embed yubico/*.pem
var anchors embed.FS

func verifyYubico(att protocol.AttestationObject) error {
	chain, ok := att.AttStatement["x5c"].([]any)
	if att.Format != "packed" || !ok || len(chain) == 0 {
		return errors.New("missing Yubico packed attestation")
	}
	der, _ := chain[0].([]byte)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	files, err := anchors.ReadDir("yubico")
	if err != nil {
		return err
	}
	for _, file := range files {
		data, err := anchors.ReadFile("yubico/" + file.Name())
		if err != nil {
			return err
		}
		pool := roots
		if strings.Contains(file.Name(), "intermediate") {
			pool = intermediates
		}
		if !pool.AppendCertsFromPEM(data) {
			return errors.New("invalid Yubico certificate bundle")
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err
}

// go-webauthn has verified the packed self-signature. The AAGUID identifies
// Trezor firmware for compatibility, but is not proof of hardware provenance.
func verifyTrezor(att protocol.AttestationObject) error {
	const trezorAAGUID = "d6d0bdc362eec4dbde8d7a656e4a4487"
	if att.Format != "packed" || hex.EncodeToString(att.AuthData.AttData.AAGUID) != trezorAAGUID ||
		len(att.AttStatement) != 2 || att.AttStatement["alg"] != int64(-7) || att.AttStatement["sig"] == nil {
		return errors.New("expected Trezor packed ES256 self-attestation")
	}
	return nil
}
