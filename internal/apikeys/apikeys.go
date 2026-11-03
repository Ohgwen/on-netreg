// Package apikeys issues and verifies the bearer tokens that authenticate
// callers of /api/v1/.... Only a SHA-256 hash of each raw key is ever
// stored; the raw key is returned once, at creation, and can't be
// recovered afterwards.
package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/Ohgwen/on-netreg/internal/db"
)

// rawKeyBytes is the amount of entropy in a generated key, before hex
// encoding (32 bytes = 256 bits).
const rawKeyBytes = 32

// keyPrefixLen is how much of the raw key is kept in cleartext for display.
const keyPrefixLen = 8

// Generate creates a new API key named name, attributed to createdBy (the
// current user's display name/email), with the given scope, and returns
// the raw key alongside the stored record. The raw key is never stored and
// this is the only chance to see it.
func Generate(gdb *gorm.DB, name, createdBy string, scope db.APIKeyScope) (rawKey string, rec db.APIKey, err error) {
	if !scope.Valid() {
		return "", db.APIKey{}, fmt.Errorf("invalid scope %q", scope)
	}
	buf := make([]byte, rawKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", db.APIKey{}, fmt.Errorf("generating key: %w", err)
	}
	rawKey = "nrk_" + hex.EncodeToString(buf)

	rec = db.APIKey{
		Name:      name,
		KeyPrefix: rawKey[:keyPrefixLen],
		KeyHash:   hash(rawKey),
		Scope:     scope,
		CreatedBy: createdBy,
		CreatedAt: time.Now(),
	}
	if err := gdb.Create(&rec).Error; err != nil {
		return "", db.APIKey{}, fmt.Errorf("saving key: %w", err)
	}
	return rawKey, rec, nil
}

// Verify looks up raw by its hash and, if found, records LastUsedAt.
func Verify(gdb *gorm.DB, raw string) (db.APIKey, bool, error) {
	if raw == "" {
		return db.APIKey{}, false, nil
	}
	var rec db.APIKey
	err := gdb.Where("key_hash = ?", hash(raw)).First(&rec).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return db.APIKey{}, false, nil
	case err != nil:
		return db.APIKey{}, false, err
	}
	now := time.Now()
	rec.LastUsedAt = &now
	if err := gdb.Model(&rec).Update("last_used_at", now).Error; err != nil {
		return db.APIKey{}, false, err
	}
	return rec, true, nil
}

// Revoke permanently deletes an API key by ID.
func Revoke(gdb *gorm.DB, id uint) error {
	return gdb.Delete(&db.APIKey{}, id).Error
}

// List returns every API key, most recently created first. The raw key is
// never available, only the stored metadata.
func List(gdb *gorm.DB) ([]db.APIKey, error) {
	var keys []db.APIKey
	err := gdb.Order("created_at desc").Find(&keys).Error
	return keys, err
}

func hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
