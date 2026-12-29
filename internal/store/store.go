package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Layer represents the source scope of a PATH entry.
type Layer string

const (
	LayerMachine Layer = "Machine"
	LayerUser    Layer = "User"
	LayerProcess Layer = "Process"
)

// RegType represents the Windows registry value type.
type RegType string

const (
	RegSZ       RegType = "REG_SZ"
	RegExpandSZ RegType = "REG_EXPAND_SZ"
	RegNone     RegType = "REG_NONE"
	RegOther    RegType = "REG_OTHER"
)

// RegPathValue holds the raw registry PATH string and its original type.
type RegPathValue struct {
	Raw  string  `json:"raw"`
	Type RegType `json:"type"`
	// Exists indicates whether the registry value was present.
	Exists bool `json:"exists"`
}

// Entry represents a single parsed PATH segment, preserving its raw form.
type Entry struct {
	Index    int    `json:"index"`
	Layer    Layer  `json:"layer"`
	Raw      string `json:"raw"`
	Trimmed  string `json:"trimmed"`
	Expanded string `json:"expanded"`
	Norm     string `json:"norm"`
	Empty    bool   `json:"empty,omitempty"`
	Quoted   bool   `json:"quoted,omitempty"`
	HasVars  bool   `json:"has_vars,omitempty"`
}

// SnapshotState captures the full read-only view of Machine/User/Process PATH.
type SnapshotState struct {
	Machine   RegPathValue `json:"machine"`
	User      RegPathValue `json:"user"`
	Process   string       `json:"process"`
	PathExt   string       `json:"pathext"`
	LocalApp  string       `json:"local_app_data,omitempty"`
}

// Store abstracts Windows registry and environment access for safe testing.
type Store interface {
	ReadMachinePath() (RegPathValue, error)
	ReadUserPath() (RegPathValue, error)
	WriteUserPath(raw string, regType RegType) error
	BroadcastEnvChange() error
	ProcessPath() string
	PathExt() string
	ExpandEnv(s string) string
	Getenv(key string) string
	Stat(path string) (os.FileInfo, error)
	Lstat(path string) (os.FileInfo, error)
	IsReparsePoint(path string) bool
}

var envVarPattern = regexp.MustCompile(`%[^%]+%`)

// ContainsEnvVar reports whether s contains at least one %VAR% reference.
func ContainsEnvVar(s string) bool {
	return envVarPattern.MatchString(s)
}

// PreferredWriteType chooses the correct registry type when writing HKCU\Environment\Path.
// Preserves REG_EXPAND_SZ whenever the value contains %...% or when previously REG_EXPAND_SZ.
func PreferredWriteType(raw string, previous RegType) RegType {
	if ContainsEnvVar(raw) {
		return RegExpandSZ
	}
	if previous == RegExpandSZ {
		return RegExpandSZ
	}
	return RegSZ
}

// SplitPath splits a Windows semicolon-delimited PATH string into raw segments.
// Unlike filepath.SplitList, it preserves empty segments (e.g. "a;;b") so diagnostics can report them.
func SplitPath(raw string) []string {
	if raw == "" {
		return nil
	}
	return strings.Split(raw, ";")
}

// JoinPath joins raw PATH entries back using Windows semicolon separator.
func JoinPath(entries []string) string {
	return strings.Join(entries, ";")
}

// CleanQuotes strips a single matching pair of surrounding double quotes.
func CleanQuotes(s string) (unquoted string, hadQuotes bool) {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		return t[1 : len(t)-1], true
	}
	return t, strings.Contains(t, `"`)
}

// NormalizePath produces a canonical case-insensitive key for duplicate detection.
// It unquotes, trims whitespace, converts forward slashes to backslashes,
// collapses duplicate slashes (preserving UNC prefix \\), and removes trailing backslash
// except for drive roots like C:\.
func NormalizePath(p string) string {
	s, _ := CleanQuotes(p)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "/", `\`)
	isUNC := strings.HasPrefix(s, `\\`)
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	if isUNC && !strings.HasPrefix(s, `\\`) {
		s = `\` + s
	}
	// Strip trailing backslash except for drive root "C:\" or root "\".
	for len(s) > 1 && strings.HasSuffix(s, `\`) {
		if len(s) == 3 && s[1] == ':' {
			break
		}
		s = strings.TrimSuffix(s, `\`)
	}
	return strings.ToLower(s)
}

// ParseEntries parses a raw semicolon-delimited PATH value into structured Entries.
func ParseEntries(raw string, layer Layer, st Store) []Entry {
	parts := SplitPath(raw)
	if len(parts) == 0 {
		return nil
	}
	entries := make([]Entry, 0, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		unquoted, quoted := CleanQuotes(trimmed)
		empty := unquoted == ""
		expanded := ""
		if !empty {
			expanded = st.ExpandEnv(unquoted)
		}
		norm := NormalizePath(expanded)
		if norm == "" && !empty {
			norm = NormalizePath(unquoted)
		}
		entries = append(entries, Entry{
			Index:    i,
			Layer:    layer,
			Raw:      part,
			Trimmed:  unquoted,
			Expanded: expanded,
			Norm:     norm,
			Empty:    empty,
			Quoted:   quoted,
			HasVars:  ContainsEnvVar(unquoted),
		})
	}
	return entries
}

// ParsePathExt returns normalized lowercase extensions from PATHEXT (always starting with a dot).
func ParsePathExt(pathext string) []string {
	if strings.TrimSpace(pathext) == "" {
		pathext = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"
	}
	seen := make(map[string]bool)
	var out []string
	for _, ext := range strings.Split(pathext, ";") {
		e := strings.ToLower(strings.TrimSpace(ext))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// ExpandWithMap expands Windows-style %VAR% placeholders using a case-insensitive map.
func ExpandWithMap(s string, env map[string]string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	lower := make(map[string]string, len(env))
	for k, v := range env {
		lower[strings.ToLower(k)] = v
	}
	return envVarPattern.ReplaceAllStringFunc(s, func(match string) string {
		key := strings.ToLower(match[1 : len(match)-1])
		if val, ok := lower[key]; ok {
			return val
		}
		return match
	})
}

// TrimTrailingSlashForDisplay cleans a raw entry for clean storage while keeping %VAR% intact.
// It removes surrounding quotes, leading/trailing whitespace, and trailing backslash (except C:\).
func TrimTrailingSlashForDisplay(raw string) string {
	s, _ := CleanQuotes(raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for len(s) > 1 && strings.HasSuffix(s, `\`) {
		if len(s) == 3 && s[1] == ':' {
			break
		}
		s = strings.TrimSuffix(s, `\`)
	}
	return s
}

// IsWindowsAppsPath checks whether a path points inside Microsoft\WindowsApps.
func IsWindowsAppsPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	return strings.Contains(low, `\microsoft\windowsapps\`) || strings.HasSuffix(low, `\microsoft\windowsapps`)
}

// SameCleanDir compares two expanded directory paths on Windows case-insensitively.
func SameCleanDir(a, b string) bool {
	return NormalizePath(filepath.Clean(a)) == NormalizePath(filepath.Clean(b))
}
