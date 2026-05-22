package token_service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

type Signer interface {
	Sign(payload []byte) ([]byte, error)
	Verify(token, signature []byte) (bool, error)
	Algorithm() string
}

type TokenService struct {
	signer       Signer
	refreshStore RefreshTokenStore
	accessTTL    time.Duration
	refreshTTL   time.Duration
}

type RefreshTokenStore interface {
	Store(userID, hashedToken string, expiresAt time.Time) error
	Exists(userID, hashedToken string) (bool, error)
	Revoke(userID, hashedToken string) error
	RevokeAll(userID string) error
}

func NewTokenService(signer Signer, store RefreshTokenStore, accessTTL, refreshTTL time.Duration) *TokenService {
	return &TokenService{
		signer:       signer,
		refreshStore: store,
		accessTTL:    accessTTL,
		refreshTTL:   refreshTTL,
	}
}

// GenerateAccessToken creates a signed JWT (EdDSA)
func (s *TokenService) GenerateAccessToken(userID string, claims map[string]any, ttl time.Duration) (string, error) {
	header := JWTHeader{
		Alg: s.signer.Algorithm(),
		Typ: "JWT",
	}
	exp := time.Now().Add(ttl).Unix()
	stdClaims := JWTClaims{
		Sub:   userID,
		Exp:   exp,
		Iat:   time.Now().Unix(),
		Extra: claims,
	}
	headerSeg, err := encodeSegment(header)
	if err != nil {
		return "", err
	}
	claimsSeg, err := encodeSegment(stdClaims)
	if err != nil {
		return "", err
	}
	toSign := headerSeg + "." + claimsSeg
	sig, err := s.signer.Sign([]byte(toSign))
	if err != nil {
		return "", err
	}
	sigSeg := base64.RawURLEncoding.EncodeToString(sig)
	return toSign + "." + sigSeg, nil
}

// GenerateRefreshToken creates a secure opaque refresh token
func (s *TokenService) GenerateRefreshToken(userID string, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	token := base64.URLEncoding.EncodeToString(b)
	hashed := hashToken(token)
	expiresAt := time.Now().Add(ttl)
	if err := s.refreshStore.Store(userID, hashed, expiresAt); err != nil {
		return "", err
	}
	return token, nil
}

// ValidateAccessToken verifies JWT signature, expiry, structure
func (s *TokenService) ValidateAccessToken(token string) (bool, error) {
	header, claims, sig, err := ParseJWT(token)
	if err != nil {
		return false, err
	}
	if header.Alg != s.signer.Algorithm() {
		return false, errors.New("unexpected signing algorithm")
	}
	toVerify := strings.Join(strings.Split(token, ".")[:2], ".")
	ok, err := s.signer.Verify([]byte(toVerify), sig)
	if err != nil || !ok {
		return false, errors.New("invalid signature")
	}
	if time.Now().Unix() > claims.Exp {
		return false, errors.New("token expired")
	}
	return true, nil
}

// ValidateRefreshToken checks existence, expiry, revocation
func (s *TokenService) ValidateRefreshToken(token string) (bool, error) {
	return s.validateRefreshTokenInternal(token)
}

func (s *TokenService) validateRefreshTokenInternal(token string) (bool, error) {
	hashed := hashToken(token)
	// For demo, assume userID is not needed for lookup (depends on store impl)
	// In real impl, you may want to parse userID from session or store mapping
	// Here, we require store to support lookup by hashed token only
	// (You can adapt this as needed)
	// We'll use Exists("", hashed) for now
	return s.refreshStore.Exists("", hashed)
}

// ParseClaims extracts claims from JWT
func (s *TokenService) ParseClaims(token string) (map[string]any, error) {
	_, claims, _, err := ParseJWT(token)
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"sub": claims.Sub,
		"exp": claims.Exp,
		"iat": claims.Iat,
	}
	for k, v := range claims.Extra {
		result[k] = v
	}
	return result, nil
}

// RefreshTokens validates, rotates, and issues new tokens
func (s *TokenService) RefreshTokens(refreshToken string) (accessToken, newRefreshToken string, err error) {
	ok, err := s.ValidateRefreshToken(refreshToken)
	if err != nil || !ok {
		return "", "", errors.New("invalid refresh token")
	}
	// Revoke old refresh token
	err = s.RevokeRefreshToken(refreshToken)
	if err != nil {
		return "", "", err
	}
	// For demo, userID is not extracted from token (depends on store/session impl)
	// In real impl, you may want to map refresh token to userID
	userID := "" // TODO: implement mapping
	claims := map[string]any{}
	accessToken, err = s.GenerateAccessToken(userID, claims, s.accessTTL)
	if err != nil {
		return "", "", err
	}
	newRefreshToken, err = s.GenerateRefreshToken(userID, s.refreshTTL)
	if err != nil {
		return "", "", err
	}
	return accessToken, newRefreshToken, nil
}

// RevokeRefreshToken invalidates a refresh token
func (s *TokenService) RevokeRefreshToken(refreshToken string) error {
	hashed := hashToken(refreshToken)
	return s.refreshStore.Revoke("", hashed)
}

// RevokeAllUserSessions invalidates all refresh tokens for a user
func (s *TokenService) RevokeAllUserSessions(userID string) error {
	return s.refreshStore.RevokeAll(userID)
}

// --- helpers ---

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return base64.URLEncoding.EncodeToString(h[:])
}
