//go:build !windows

package store

import (
	"errors"
	"os"
)

type stubStore struct{}

// NewSystemStore returns an unsupported stub on non-Windows platforms.
func NewSystemStore() Store {
	return &stubStore{}
}

func (s *stubStore) ReadMachinePath() (RegPathValue, error) {
	return RegPathValue{}, errors.New("windows registry is only available on windows")
}

func (s *stubStore) ReadUserPath() (RegPathValue, error) {
	return RegPathValue{}, errors.New("windows registry is only available on windows")
}

func (s *stubStore) WriteUserPath(raw string, regType RegType) error {
	return errors.New("windows registry is only available on windows")
}

func (s *stubStore) BroadcastEnvChange() error {
	return errors.New("WM_SETTINGCHANGE broadcast is only available on windows")
}

func (s *stubStore) ProcessPath() string { return os.Getenv("PATH") }
func (s *stubStore) PathExt() string     { return os.Getenv("PATHEXT") }
func (s *stubStore) ExpandEnv(v string) string {
	return os.ExpandEnv(v)
}
func (s *stubStore) Getenv(key string) string             { return os.Getenv(key) }
func (s *stubStore) Stat(path string) (os.FileInfo, error) { return os.Stat(path) }
func (s *stubStore) Lstat(path string) (os.FileInfo, error) { return os.Lstat(path) }
func (s *stubStore) IsReparsePoint(path string) bool      { return false }
