package service

import (
	"github.com/californianights/meme_vault/services/auth_service/internal/domain/auth/models"

	"github.com/google/uuid"
)

type AuthRepository interface {
	Register(user models.User, password string) error
	GetByEmail(email string) (models.User, error)
}

type TokenService interface {
	GenerateAccessToken(userID string) (string, error)
	GenerateRefreshToken(userID string) (string, error)
}

type IDGenerator interface {
	Generate() (uuid.UUID, error)
}

type Encryptor interface {
	Encrypt(password string) (string, error)
}

type AuthService struct {
	IDGenerator    IDGenerator
	TokenService   TokenService
	AuthRepository AuthRepository
	Encryptor      Encryptor
}

func NewAuthService(tokenService TokenService, encryptor Encryptor, idGenerator IDGenerator, authRepository AuthRepository) *AuthService {
	return &AuthService{
		IDGenerator:    idGenerator,
		TokenService:   tokenService,
		AuthRepository: authRepository,
		Encryptor:      encryptor,
	}
}

func (s *AuthService) Register(email, password string) (string, string, error) {
	hashedPassword, err := s.Encryptor.Encrypt(password)
	if err != nil {
		return "", "", err
	}

	id, err := s.IDGenerator.Generate()
	if err != nil {
		return "", "", err
	}

	user := models.User{
		ID:           id,
		Email:        email,
		HashPassword: hashedPassword,
	}

	err = s.AuthRepository.Register(user, hashedPassword)
	if err != nil {
		return "", "", err
	}

	accessToken, err := s.TokenService.GenerateAccessToken(user.ID.String())
	if err != nil {
		return "", "", err
	}

	refreshToken, err := s.TokenService.GenerateRefreshToken(user.ID.String())
	if err != nil {
		return "", "", err
	}

	return accessToken, refreshToken, err
}

func (s *AuthService) Login(email, password string) (string, string, error) {
	user, err := s.AuthRepository.GetByEmail(email)
	if err != nil {
		return "", "", err
	}

	hashedPassword, err := s.Encryptor.Encrypt(password)
	if err != nil {
		return "", "", err
	}

	if hashedPassword != user.HashPassword {
		return "", "", err
	}

	accessToken, err := s.TokenService.GenerateAccessToken(user.ID.String())
	if err != nil {
		return "", "", err
	}

	refreshToken, err := s.TokenService.GenerateRefreshToken(user.ID.String())
	if err != nil {
		return "", "", err
	}

	return accessToken, refreshToken, nil
}
