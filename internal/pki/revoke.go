package pki

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxRevocations = 1 << 20

var serialHex = regexp.MustCompile(`^[1-9a-f][0-9a-f]{0,39}$`)

// revocationCache re-parses the list only when its file identity, size or
// modification time changes. The file is still opened on every check, so a
// list that disappears or becomes unreadable fails closed, as does a parse error.
type revocationCache struct {
	path    string
	mu      sync.Mutex
	info    os.FileInfo
	entries map[string]bool
}

func (c *revocationCache) revoked(serial string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, err := c.load()
	if err != nil {
		c.info, c.entries = nil, nil
		return false, err
	}
	return entries[serial], nil
}

func (c *revocationCache) load() (map[string]bool, error) {
	f, err := os.Open(c.path)
	if err != nil {
		return nil, errors.New("revocation list unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("revocation list unavailable")
	}
	// A file modified within the last two seconds is re-read on every check,
	// because coarse timestamps cannot distinguish two quick in-place writes.
	if c.info != nil && os.SameFile(c.info, info) && c.info.Size() == info.Size() && c.info.ModTime().Equal(info.ModTime()) &&
		time.Since(info.ModTime()) >= 2*time.Second {
		return c.entries, nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRevocations+1))
	if err != nil || len(raw) > maxRevocations {
		return nil, errors.New("revocation list unavailable")
	}
	entries, err := parseRevocations(raw)
	if err != nil {
		return nil, err
	}
	c.info, c.entries = info, entries
	return entries, nil
}

func readRevocations(path string) (map[string]bool, error) {
	raw, err := ReadFile(path, maxRevocations)
	if err != nil {
		return nil, errors.New("revocation list unavailable")
	}
	return parseRevocations(raw)
}

func parseRevocations(raw []byte) (map[string]bool, error) {
	result := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		value := strings.TrimSpace(line)
		if value == "" {
			continue
		}
		if !serialHex.MatchString(value) {
			return nil, errors.New("malformed revocation list")
		}
		result[value] = true
	}
	return result, nil
}

func Revoke(path, serial string) error {
	if !serialHex.MatchString(serial) {
		return errors.New("invalid certificate serial")
	}
	lock := path + ".lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return errors.New("revocation list is locked or inaccessible")
	}
	defer os.Remove(lock)
	entries, err := readRevocations(path)
	if err != nil {
		return err
	}
	if entries[serial] {
		return nil
	}
	entries[serial] = true
	list := make([]string, 0, len(entries))
	for value := range entries {
		list = append(list, value)
	}
	slices.Sort(list)
	raw := strings.Join(list, "\n") + "\n"
	if len(raw) > maxRevocations {
		return errors.New("revocation list exceeds size limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".aegis-revocations-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(raw)
	syncErr := f.Sync()
	if err := errors.Join(writeErr, syncErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
