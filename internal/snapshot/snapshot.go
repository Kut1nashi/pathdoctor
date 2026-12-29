package snapshot

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Kut1nashi/pathdoctor/internal/store"
)

// File represents a persisted JSON snapshot of Windows PATH registry state.
type File struct {
	Version   int                `json:"version"`
	CreatedAt time.Time          `json:"created_at"`
	Reason    string             `json:"reason,omitempty"`
	Machine   store.RegPathValue `json:"machine"`
	User      store.RegPathValue `json:"user"`
}

// EntryInfo summarizes a snapshot file on disk.
type EntryInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	CreatedAt time.Time `json:"created_at"`
	Reason    string    `json:"reason,omitempty"`
	UserLen   int       `json:"user_len"`
	UserType  string    `json:"user_type"`
}

// DefaultDir returns %LOCALAPPDATA%\pathdoctor\snapshots.
func DefaultDir(st store.Store) string {
	local := st.Getenv("LOCALAPPDATA")
	if local == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			local = filepath.Join(home, "AppData", "Local")
		} else {
			local = "."
		}
	}
	return filepath.Join(local, "pathdoctor", "snapshots")
}

// Save captures the current Machine and User registry PATH values to a timestamped JSON file.
func Save(st store.Store, dir, reason string) (string, File, error) {
	if dir == "" {
		dir = DefaultDir(st)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", File{}, fmt.Errorf("create snapshot dir %s: %w", dir, err)
	}

	machineVal, err := st.ReadMachinePath()
	if err != nil {
		return "", File{}, fmt.Errorf("read Machine PATH: %w", err)
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return "", File{}, fmt.Errorf("read User PATH: %w", err)
	}

	now := time.Now().UTC()
	snap := File{
		Version:   1,
		CreatedAt: now,
		Reason:    reason,
		Machine:   machineVal,
		User:      userVal,
	}

	name := fmt.Sprintf("path-snapshot-%s.json", now.Format("20060102-150405.000"))
	fullPath := filepath.Join(dir, name)
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return "", File{}, fmt.Errorf("marshal snapshot: %w", err)
	}
	if err := os.WriteFile(fullPath, data, 0o600); err != nil {
		return "", File{}, fmt.Errorf("write snapshot %s: %w", fullPath, err)
	}
	return fullPath, snap, nil
}

// Load reads and parses a snapshot JSON file.
func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	var snap File
	if err := json.Unmarshal(data, &snap); err != nil {
		return File{}, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	return snap, nil
}

// List returns all valid snapshot JSON files in dir, newest first.
func List(dir string) ([]EntryInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read snapshot dir %s: %w", dir, err)
	}
	var out []EntryInfo
	for _, de := range entries {
		if de.IsDir() || filepath.Ext(de.Name()) != ".json" {
			continue
		}
		full := filepath.Join(dir, de.Name())
		snap, err := Load(full)
		if err != nil {
			continue
		}
		out = append(out, EntryInfo{
			Name:      de.Name(),
			Path:      full,
			CreatedAt: snap.CreatedAt,
			Reason:    snap.Reason,
			UserLen:   len(snap.User.Raw),
			UserType:  string(snap.User.Type),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}
