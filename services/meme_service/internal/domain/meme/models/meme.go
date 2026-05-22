package models

import "time"

type Meme struct {
	ID          string
	OwnerID     string
	Title       string
	Description string
	Tags        []MemeTag
	CreatedAt   time.Time
}

type MemeMetadata struct {
	ID       string
	MemeID   string
	MimeType string
	Size     int64
	Width    int
	Height   int
	Options  []Option
}

type MemeTag struct {
	ID     string
	MemeID string
	Tag    string
}

type Option struct {
	key   string
	value string
}
