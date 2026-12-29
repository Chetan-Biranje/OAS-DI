// Package evidence implements Module 10 (Evidence Intelligence) as a
// content-addressed SHA-256 WORM (Write-Once-Read-Many) blob store.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// SealedRef is returned after durably sealing an evidence blob.
type SealedRef struct {
	SHA256     string `json:"sha256"`
	ByteLength int64  `json:"byte_length"`
	Path       string `json:"path"`
}

// Store manages immutable content-addressed blobs under RootDir.
type Store struct {
	RootDir string
}

// NewStore creates a Store backed by rootDir.
func NewStore(rootDir string) (*Store, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("evidence root directory cannot be empty")
	}
	if err := os.MkdirAll(filepath.Join(rootDir, ".staging"), 0o700); err != nil {
		return nil, err
	}
	return &Store{RootDir: rootDir}, nil
}

func (s *Store) blobPath(hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid sha256 hash length")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid lowercase hex sha256 hash")
	}
	return filepath.Join(s.RootDir, "blobs", hash[:2], hash+".bin"), nil
}

// Seal writes data atomically to staging, fsyncs, computes SHA-256, and moves into WORM storage.
// If the blob already exists, its integrity is verified rather than overwritten.
func (s *Store) Seal(r io.Reader) (SealedRef, error) {
	stageDir := filepath.Join(s.RootDir, ".staging")
	tmp, err := os.CreateTemp(stageDir, "ev-*")
	if err != nil {
		return SealedRef{}, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		return SealedRef{}, err
	}
	if err := tmp.Sync(); err != nil {
		return SealedRef{}, err
	}
	if err := tmp.Close(); err != nil {
		return SealedRef{}, err
	}

	hash := hex.EncodeToString(h.Sum(nil))
	dst, err := s.blobPath(hash)
	if err != nil {
		return SealedRef{}, err
	}

	if _, err := os.Stat(dst); err == nil {
		// Already sealed: verify integrity and never overwrite.
		if err := s.Verify(hash, n); err != nil {
			return SealedRef{}, fmt.Errorf("existing sealed blob failed integrity check: %w", err)
		}
		return SealedRef{SHA256: hash, ByteLength: n, Path: dst}, nil
	} else if !os.IsNotExist(err) {
		return SealedRef{}, err
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return SealedRef{}, err
	}
	if err := os.Chmod(tmpPath, 0o400); err != nil {
		return SealedRef{}, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return SealedRef{}, err
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return SealedRef{}, err
	}
	cleanup = false
	return SealedRef{SHA256: hash, ByteLength: n, Path: dst}, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Verify recomputes the SHA-256 and byte count of a sealed blob using os.Root
// confinement so symlinks cannot escape RootDir.
func (s *Store) Verify(hash string, expectedLength int64) error {
	if len(hash) != 64 {
		return errors.New("invalid sha256 hash length")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return errors.New("invalid lowercase hex sha256 hash")
	}
	root, err := os.OpenRoot(s.RootDir)
	if err != nil {
		return err
	}
	defer root.Close()

	rel := filepath.Join("blobs", hash[:2], hash+".bin")
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != expectedLength || hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("evidence integrity mismatch for %s", hash)
	}
	return nil
}
