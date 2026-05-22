package service

import "github.com/californianights/meme_vault/services/meme_service/internal/domain/meme/models"

type MemeRepository interface {
	CreateMeme(meme models.Meme) error
	GetMemeByID(id string) (models.Meme, error)
}

type MemeService struct {
	memeRepository MemeRepository
}

func NewMemeService(memeRepository MemeRepository) *MemeService {
	return &MemeService{
		memeRepository: memeRepository,
	}
}

func (s *MemeService) CreateMeme(meme models.Meme) error {
	return nil
}
