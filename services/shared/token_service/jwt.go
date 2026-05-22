package token_service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// JWTHeader represents the JWT header
// {"alg":"EdDSA","typ":"JWT"}
type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// JWTClaims represents standard JWT claims
// You can extend this struct as needed
type JWTClaims struct {
	Sub   string         `json:"sub"`
	Exp   int64          `json:"exp"`
	Iat   int64          `json:"iat"`
	Extra map[string]any `json:"extra,omitempty"`
}

func encodeSegment(data any) (string, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ParseJWT parses a JWT and returns header, claims, and signature
func ParseJWT(token string) (JWTHeader, JWTClaims, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return JWTHeader{}, JWTClaims{}, nil, errors.New("invalid JWT format")
	}
	var header JWTHeader
	if err := decodeSegment(parts[0], &header); err != nil {
		return JWTHeader{}, JWTClaims{}, nil, err
	}
	var claims JWTClaims
	if err := decodeSegment(parts[1], &claims); err != nil {
		return JWTHeader{}, JWTClaims{}, nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return JWTHeader{}, JWTClaims{}, nil, err
	}
	return header, claims, sig, nil
}
