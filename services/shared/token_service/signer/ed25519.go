package signer

import (
	"crypto/ed25519"
	"errors"
)

// Ed25519Signer implements Signer using Ed25519
type Ed25519Signer struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

func NewEd25519Signer(privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) *Ed25519Signer {
	return &Ed25519Signer{privateKey: privateKey, publicKey: publicKey}
}

func (s *Ed25519Signer) Sign(payload []byte) ([]byte, error) {
	if s.privateKey == nil {
		return nil, errors.New("private key is nil")
	}
	return ed25519.Sign(s.privateKey, payload), nil
}

func (s *Ed25519Signer) Verify(token, signature []byte) (bool, error) {
	if s.publicKey == nil {
		return false, errors.New("public key is nil")
	}
	return ed25519.Verify(s.publicKey, token, signature), nil
}

func (s *Ed25519Signer) Algorithm() string {
	return "EdDSA"
}
