package store

import (
	"os"
	"strings"
	"sync"
)

// MockStore is an isolated in-memory Store for unit tests.
// It never touches the host Windows registry.
type MockStore struct {
	mu            sync.Mutex
	Machine       RegPathValue
	User          RegPathValue
	Process       string
	Ext           string
	Env           map[string]string
	ReparsePoints map[string]bool

	WriteCalls     int
	BroadcastCalls int
	LastWritten    RegPathValue
}

// NewMockStore creates a MockStore with sensible defaults.
func NewMockStore() *MockStore {
	return &MockStore{
		Ext:           ".COM;.EXE;.BAT;.CMD",
		Env:           make(map[string]string),
		ReparsePoints: make(map[string]bool),
	}
}

func (m *MockStore) ReadMachinePath() (RegPathValue, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Machine, nil
}

func (m *MockStore) ReadUserPath() (RegPathValue, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.User, nil
}

func (m *MockStore) WriteUserPath(raw string, regType RegType) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.WriteCalls++
	val := RegPathValue{Raw: raw, Type: regType, Exists: true}
	m.User = val
	m.LastWritten = val
	return nil
}

func (m *MockStore) BroadcastEnvChange() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.BroadcastCalls++
	return nil
}

func (m *MockStore) ProcessPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Process
}

func (m *MockStore) PathExt() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Ext
}

func (m *MockStore) ExpandEnv(s string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ExpandWithMap(s, m.Env)
}

func (m *MockStore) Getenv(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.Env {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func (m *MockStore) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

func (m *MockStore) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

func (m *MockStore) IsReparsePoint(path string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ReparsePoints == nil {
		return false
	}
	return m.ReparsePoints[NormalizePath(path)]
}
