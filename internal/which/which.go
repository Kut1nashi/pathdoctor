package which

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Kut1nashi/pathdoctor/internal/store"
)

// SourceLayer identifies where a matched executable came from.
type SourceLayer string

const (
	SourceMachine     SourceLayer = "Machine"
	SourceUser        SourceLayer = "User"
	SourceProcessOnly SourceLayer = "Process-only"
)

// Match describes one discovered executable for a command name.
type Match struct {
	Rank           int         `json:"rank"`
	Active         bool        `json:"active"`
	Layer          SourceLayer `json:"layer"`
	Path           string      `json:"path"`
	Dir            string      `json:"dir"`
	Ext            string      `json:"ext"`
	Size           int64       `json:"size"`
	IsReparsePoint bool        `json:"is_reparse_point,omitempty"`
	IsWindowsApps  bool        `json:"is_windows_apps,omitempty"`
	IsStub         bool        `json:"is_stub,omitempty"`
	StubReason     string      `json:"stub_reason,omitempty"`
}

// Result holds all matches for a single queried command.
type Result struct {
	Command string  `json:"command"`
	Matches []Match `json:"matches"`
}

// SearchDir pairs an expanded directory with its effective layer attribution.
type SearchDir struct {
	Dir   string
	Norm  string
	Layer SourceLayer
}

// BuildSearchOrder builds the effective Windows lookup order:
// Machine -> User -> Process-only entries not already covered by Machine/User.
func BuildSearchOrder(st store.Store) ([]SearchDir, error) {
	machineVal, err := st.ReadMachinePath()
	if err != nil {
		return nil, err
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return nil, err
	}
	return BuildSearchOrderFromValues(machineVal.Raw, userVal.Raw, st.ProcessPath(), st), nil
}

// BuildSearchOrderFromValues constructs lookup order from already-read values.
func BuildSearchOrderFromValues(machineRaw, userRaw, processRaw string, st store.Store) []SearchDir {
	seen := make(map[string]bool)
	var out []SearchDir

	appendLayer := func(raw string, layer store.Layer, src SourceLayer) {
		for _, e := range store.ParseEntries(raw, layer, st) {
			if e.Empty || e.Expanded == "" || e.Norm == "" {
				continue
			}
			if seen[e.Norm] {
				continue
			}
			seen[e.Norm] = true
			out = append(out, SearchDir{
				Dir:   e.Expanded,
				Norm:  e.Norm,
				Layer: src,
			})
		}
	}

	appendLayer(machineRaw, store.LayerMachine, SourceMachine)
	appendLayer(userRaw, store.LayerUser, SourceUser)
	appendLayer(processRaw, store.LayerProcess, SourceProcessOnly)
	return out
}

// DetectStub inspects a matched file path to identify Microsoft Store App Execution Aliases
// (e.g. %LOCALAPPDATA%\Microsoft\WindowsApps\python.exe) or 0-byte reparse point stubs.
func DetectStub(st store.Store, path string) (isWinApps bool, isReparse bool, isStub bool, size int64, reason string) {
	isWinApps = store.IsWindowsAppsPath(path)
	isReparse = st.IsReparsePoint(path)

	linfo, lerr := st.Lstat(path)
	if lerr == nil {
		size = linfo.Size()
		if linfo.Mode()&os.ModeSymlink != 0 {
			isReparse = true
		}
	}

	if isWinApps && size == 0 {
		return true, isReparse, true, size, "Microsoft Store App Execution Alias (0-byte WindowsApps stub)"
	}
	if isWinApps && isReparse {
		return true, true, true, size, "Microsoft Store App Execution Alias (WindowsApps reparse point)"
	}
	if isWinApps && lerr != nil {
		return true, isReparse, true, 0, "Microsoft Store App Execution Alias (inaccessible WindowsApps placeholder)"
	}
	if isReparse && size == 0 {
		return false, true, true, 0, "0-byte reparse point placeholder"
	}
	return isWinApps, isReparse, false, size, ""
}

// Locate finds all matching executables for cmd in Windows resolution order.
// If all is false, only the #1 active match is returned.
func Locate(st store.Store, cmd string, all bool) (Result, error) {
	dirs, err := BuildSearchOrder(st)
	if err != nil {
		return Result{Command: cmd}, err
	}
	exts := store.ParsePathExt(st.PathExt())
	return LocateWithOrder(st, cmd, dirs, exts, all), nil
}

// LocateWithOrder locates cmd using precomputed search directories and PATHEXT list.
func LocateWithOrder(st store.Store, cmd string, dirs []SearchDir, exts []string, all bool) Result {
	res := Result{Command: cmd}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return res
	}

	candidates := candidateNames(cmd, exts)
	seenFiles := make(map[string]bool)
	rank := 0

	for _, d := range dirs {
		for _, name := range candidates {
			full := filepath.Join(d.Dir, name)
			info, err := st.Lstat(full)
			if err != nil {
				// WindowsApps aliases can sometimes fail Lstat? Usually Lstat succeeds,
				// but check IsReparsePoint fallback just in case.
				if !st.IsReparsePoint(full) {
					continue
				}
			} else if info.IsDir() {
				continue
			}

			normFile := store.NormalizePath(full)
			if seenFiles[normFile] {
				continue
			}
			seenFiles[normFile] = true

			rank++
			isWinApps, isReparse, isStub, size, reason := DetectStub(st, full)
			res.Matches = append(res.Matches, Match{
				Rank:           rank,
				Active:         rank == 1,
				Layer:          d.Layer,
				Path:           full,
				Dir:            d.Dir,
				Ext:            strings.ToLower(filepath.Ext(full)),
				Size:           size,
				IsReparsePoint: isReparse,
				IsWindowsApps:  isWinApps,
				IsStub:         isStub,
				StubReason:     reason,
			})
			if !all {
				return res
			}
		}
	}
	return res
}

func candidateNames(cmd string, exts []string) []string {
	ext := strings.ToLower(filepath.Ext(cmd))
	var names []string
	if ext != "" {
		// If the user supplied an explicit extension (e.g. python.exe), check it first.
		names = append(names, cmd)
		return names
	}
	for _, e := range exts {
		names = append(names, cmd+e)
	}
	return names
}
