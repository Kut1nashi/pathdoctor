package diagnose

import (
	"fmt"
	"strings"

	"github.com/Kut1nashi/pathdoctor/internal/store"
	"github.com/Kut1nashi/pathdoctor/internal/which"
)

// Severity classifies diagnostic findings.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityWarn     Severity = "WARN"
	SeverityInfo     Severity = "INFO"
)

// Code identifies the diagnostic rule that triggered a finding.
type Code string

const (
	CodeDeadDir        Code = "DEAD_DIR"
	CodeDuplicate      Code = "DUPLICATE"
	CodeNotADir        Code = "NOT_A_DIR"
	CodeEmptyOrQuoted  Code = "EMPTY_OR_QUOTED"
	CodeLengthRisk     Code = "LENGTH_RISK"
	CodeTypeMismatch   Code = "TYPE_MISMATCH"
	CodeShadowConflict Code = "SHADOW_CONFLICT"
)

// DefaultCommands are the high-frequency dev tools checked for SHADOW_CONFLICT.
var DefaultCommands = []string{
	"python", "python3", "pip", "node", "npm",
	"git", "gh", "go", "rustc", "cargo",
	"java", "dotnet", "gcc", "clang", "cmake",
	"pwsh", "curl", "ssh", "bash", "sqlite3",
}

const (
	SetxLimit = 1024
	LongLimit = 2048
)

// Finding describes a single diagnosed issue.
type Finding struct {
	Code       Code          `json:"code"`
	Severity   Severity      `json:"severity"`
	Layer      store.Layer   `json:"layer"`
	Index      int           `json:"index,omitempty"`
	Entry      string        `json:"entry,omitempty"`
	Expanded   string        `json:"expanded,omitempty"`
	Message    string        `json:"message"`
	Suggestion string        `json:"suggestion,omitempty"`
	Command    string        `json:"command,omitempty"`
	Shadow     []which.Match `json:"shadow,omitempty"`
}

// LayerSummary summarizes raw PATH stats for a single registry/process layer.
type LayerSummary struct {
	Layer      store.Layer   `json:"layer"`
	Exists     bool          `json:"exists"`
	RegType    store.RegType `json:"reg_type,omitempty"`
	CharLength int           `json:"char_length"`
	EntryCount int           `json:"entry_count"`
}

// Summary aggregates issue counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	Warn     int `json:"warn"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// Report is the complete output of a read-only PATH health audit.
type Report struct {
	Layers   []LayerSummary `json:"layers"`
	Findings []Finding      `json:"findings"`
	Shadows  []which.Result `json:"shadows"`
	Summary  Summary        `json:"summary"`
}

// Options configures Run.
type Options struct {
	Commands []string
}

// Run performs a strictly read-only full-stack PATH diagnosis.
func Run(st store.Store, opts Options) (Report, error) {
	machineVal, err := st.ReadMachinePath()
	if err != nil {
		return Report{}, fmt.Errorf("read Machine PATH: %w", err)
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return Report{}, fmt.Errorf("read User PATH: %w", err)
	}
	processRaw := st.ProcessPath()
	pathext := st.PathExt()

	machineEntries := store.ParseEntries(machineVal.Raw, store.LayerMachine, st)
	userEntries := store.ParseEntries(userVal.Raw, store.LayerUser, st)
	processEntries := store.ParseEntries(processRaw, store.LayerProcess, st)

	report := Report{
		Layers: []LayerSummary{
			{
				Layer:      store.LayerMachine,
				Exists:     machineVal.Exists,
				RegType:    machineVal.Type,
				CharLength: len(machineVal.Raw),
				EntryCount: len(machineEntries),
			},
			{
				Layer:      store.LayerUser,
				Exists:     userVal.Exists,
				RegType:    userVal.Type,
				CharLength: len(userVal.Raw),
				EntryCount: len(userEntries),
			},
			{
				Layer:      store.LayerProcess,
				Exists:     processRaw != "",
				CharLength: len(processRaw),
				EntryCount: len(processEntries),
			},
		},
	}

	// 1. TYPE_MISMATCH checks (Machine & User registry layers).
	checkTypeMismatch(&report, store.LayerMachine, machineVal)
	checkTypeMismatch(&report, store.LayerUser, userVal)

	// 2. LENGTH_RISK checks (Machine & User registry layers).
	checkLengthRisk(&report, store.LayerMachine, machineVal.Raw)
	checkLengthRisk(&report, store.LayerUser, userVal.Raw)

	// 3. Entry-level checks: EMPTY_OR_QUOTED, DUPLICATE, NOT_A_DIR, DEAD_DIR.
	seenMachine := make(map[string]int)
	checkEntries(&report, store.LayerMachine, machineEntries, st, seenMachine, nil)

	seenUser := make(map[string]int)
	checkEntries(&report, store.LayerUser, userEntries, st, seenUser, seenMachine)

	// Process layer: only inspect Process-only entries for DEAD_DIR / NOT_A_DIR / EMPTY_OR_QUOTED
	// and intra-process duplicates (since Machine+User entries legitimately appear in Process PATH).
	seenProcess := make(map[string]int)
	for _, e := range processEntries {
		if e.Empty {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeEmptyOrQuoted,
				Severity:   SeverityInfo,
				Layer:      store.LayerProcess,
				Index:      e.Index,
				Entry:      e.Raw,
				Message:    "Empty PATH segment (;;) in Process PATH",
				Suggestion: "Clean Machine/User PATH source entries that produce empty segments",
			})
			continue
		}
		if e.Quoted {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeEmptyOrQuoted,
				Severity:   SeverityInfo,
				Layer:      store.LayerProcess,
				Index:      e.Index,
				Entry:      e.Raw,
				Expanded:   e.Expanded,
				Message:    "Quoted PATH segment in Process PATH",
				Suggestion: "Remove unnecessary quotes around directory paths in PATH",
			})
		}
		if prevIdx, dup := seenProcess[e.Norm]; dup {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeDuplicate,
				Severity:   SeverityInfo,
				Layer:      store.LayerProcess,
				Index:      e.Index,
				Entry:      e.Raw,
				Expanded:   e.Expanded,
				Message:    fmt.Sprintf("Duplicate entry in Process PATH (first seen at index %d)", prevIdx),
				Suggestion: "Run `pathdoctor clean` to deduplicate User PATH entries",
			})
			continue
		}
		seenProcess[e.Norm] = e.Index

		// Skip disk checks already reported for Machine/User layers.
		if _, inM := seenMachine[e.Norm]; inM {
			continue
		}
		if _, inU := seenUser[e.Norm]; inU {
			continue
		}
		checkDiskState(&report, store.LayerProcess, e, st)
	}

	// 4. SHADOW_CONFLICT checks across effective lookup order.
	cmds := opts.Commands
	if len(cmds) == 0 {
		cmds = DefaultCommands
	}
	order := which.BuildSearchOrderFromValues(machineVal.Raw, userVal.Raw, processRaw, st)
	exts := store.ParsePathExt(pathext)

	for _, cmd := range cmds {
		res := which.LocateWithOrder(st, cmd, order, exts, true)
		if len(res.Matches) == 0 {
			continue
		}
		hasStub := false
		for _, m := range res.Matches {
			if m.IsStub {
				hasStub = true
				break
			}
		}
		if len(res.Matches) > 1 || hasStub {
			report.Shadows = append(report.Shadows, res)
			sev := SeverityWarn
			msg := fmt.Sprintf("Command `%s` resolves to %d executables; #1 (%s) shadows %d lower-priority match(es)",
				cmd, len(res.Matches), res.Matches[0].Path, len(res.Matches)-1)
			suggestion := "Reorder PATH or run `pathdoctor which " + cmd + " --all` to inspect the full shadow chain"
			if len(res.Matches) == 1 && hasStub {
				msg = fmt.Sprintf("Command `%s` resolves only to a Microsoft Store App Execution Alias stub (%s)",
					cmd, res.Matches[0].Path)
				suggestion = "Install the real tool or disable the App Execution Alias in Windows Settings"
			} else if res.Matches[0].IsStub && len(res.Matches) > 1 {
				sev = SeverityCritical
				msg = fmt.Sprintf("Command `%s` is hijacked by a Microsoft Store 0-byte stub (%s), shadowing real binary (%s)",
					cmd, res.Matches[0].Path, res.Matches[1].Path)
				suggestion = "Disable the WindowsApps alias in Settings > Apps > Advanced app settings > App execution aliases, or move the real tool directory ahead of WindowsApps"
			} else if hasStub {
				msg = fmt.Sprintf("Command `%s` has %d matches including a WindowsApps stub; #1 active is %s",
					cmd, len(res.Matches), res.Matches[0].Path)
			}
			report.Findings = append(report.Findings, Finding{
				Code:       CodeShadowConflict,
				Severity:   sev,
				Layer:      store.Layer(res.Matches[0].Layer),
				Command:    cmd,
				Entry:      res.Matches[0].Path,
				Message:    msg,
				Suggestion: suggestion,
				Shadow:     res.Matches,
			})
		}
	}

	// 5. Tally summary.
	for _, f := range report.Findings {
		switch f.Severity {
		case SeverityCritical:
			report.Summary.Critical++
		case SeverityWarn:
			report.Summary.Warn++
		default:
			report.Summary.Info++
		}
	}
	report.Summary.Total = len(report.Findings)
	return report, nil
}

func checkTypeMismatch(report *Report, layer store.Layer, val store.RegPathValue) {
	if !val.Exists {
		return
	}
	if val.Type == store.RegSZ && store.ContainsEnvVar(val.Raw) {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeTypeMismatch,
			Severity:   SeverityCritical,
			Layer:      layer,
			Entry:      val.Raw,
			Message:    fmt.Sprintf("%s PATH is stored as REG_SZ but contains %%VAR%% references; Windows will not expand them", layer),
			Suggestion: "Convert the registry value type to REG_EXPAND_SZ (writing User PATH via `pathdoctor clean --yes` does this automatically)",
		})
	}
}

func checkLengthRisk(report *Report, layer store.Layer, raw string) {
	n := len(raw)
	if n > LongLimit {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeLengthRisk,
			Severity:   SeverityCritical,
			Layer:      layer,
			Message:    fmt.Sprintf("%s PATH length is %d characters (> %d), risking truncation by legacy Windows tools and scripts", layer, n, LongLimit),
			Suggestion: "Run `pathdoctor clean` to remove dead directories and duplicates",
		})
	} else if n > SetxLimit {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeLengthRisk,
			Severity:   SeverityWarn,
			Layer:      layer,
			Message:    fmt.Sprintf("%s PATH length is %d characters (> %d); running `setx.exe` will silently truncate it to 1024 characters", layer, n, SetxLimit),
			Suggestion: "Avoid `setx.exe`; use `pathdoctor add/remove/clean` instead",
		})
	}
}

func checkEntries(report *Report, layer store.Layer, entries []store.Entry, st store.Store, seen map[string]int, parentSeen map[string]int) {
	for _, e := range entries {
		if e.Empty {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeEmptyOrQuoted,
				Severity:   SeverityInfo,
				Layer:      layer,
				Index:      e.Index,
				Entry:      e.Raw,
				Message:    fmt.Sprintf("Empty PATH segment (;;) in %s PATH at index %d", layer, e.Index),
				Suggestion: "Run `pathdoctor clean` to strip empty segments",
			})
			continue
		}
		if e.Quoted {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeEmptyOrQuoted,
				Severity:   SeverityWarn,
				Layer:      layer,
				Index:      e.Index,
				Entry:      e.Raw,
				Expanded:   e.Expanded,
				Message:    fmt.Sprintf("Quoted PATH entry in %s PATH: %s", layer, e.Raw),
				Suggestion: "Remove unnecessary quotes; Windows PATH entries must not be wrapped in double quotes",
			})
		}

		if prevIdx, dup := seen[e.Norm]; dup {
			report.Findings = append(report.Findings, Finding{
				Code:       CodeDuplicate,
				Severity:   SeverityWarn,
				Layer:      layer,
				Index:      e.Index,
				Entry:      e.Raw,
				Expanded:   e.Expanded,
				Message:    fmt.Sprintf("Duplicate %s PATH entry (same as index %d after case/slash normalization)", layer, prevIdx),
				Suggestion: "Run `pathdoctor clean` to remove duplicates",
			})
			continue
		}
		seen[e.Norm] = e.Index

		if parentSeen != nil {
			if mIdx, inMachine := parentSeen[e.Norm]; inMachine {
				report.Findings = append(report.Findings, Finding{
					Code:       CodeDuplicate,
					Severity:   SeverityWarn,
					Layer:      layer,
					Index:      e.Index,
					Entry:      e.Raw,
					Expanded:   e.Expanded,
					Message:    fmt.Sprintf("User PATH entry duplicates Machine PATH entry (Machine index %d)", mIdx),
					Suggestion: "Run `pathdoctor clean` to remove redundant User PATH duplicates",
				})
				continue
			}
		}

		checkDiskState(report, layer, e, st)
	}
}

func checkDiskState(report *Report, layer store.Layer, e store.Entry, st store.Store) {
	// Skip unresolved %VAR% entries instead of falsely flagging as dead.
	if store.ContainsEnvVar(e.Expanded) {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeDeadDir,
			Severity:   SeverityInfo,
			Layer:      layer,
			Index:      e.Index,
			Entry:      e.Raw,
			Expanded:   e.Expanded,
			Message:    fmt.Sprintf("Unexpanded environment variable in %s PATH: %s", layer, e.Raw),
			Suggestion: "Verify that the referenced environment variable is defined",
		})
		return
	}

	info, err := st.Stat(e.Expanded)
	if err != nil {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeDeadDir,
			Severity:   SeverityWarn,
			Layer:      layer,
			Index:      e.Index,
			Entry:      e.Raw,
			Expanded:   e.Expanded,
			Message:    fmt.Sprintf("Directory does not exist on disk (%s): %s", layer, e.Expanded),
			Suggestion: "Run `pathdoctor clean` to remove dead directories left behind by uninstalled software",
		})
		return
	}
	if !info.IsDir() {
		report.Findings = append(report.Findings, Finding{
			Code:       CodeNotADir,
			Severity:   SeverityWarn,
			Layer:      layer,
			Index:      e.Index,
			Entry:      e.Raw,
			Expanded:   e.Expanded,
			Message:    fmt.Sprintf("PATH entry points to a file instead of a directory (%s): %s", layer, e.Expanded),
			Suggestion: "Replace with its parent directory or remove it from PATH",
		})
	}
}

// ParseCommands splits a comma-separated command list flag into trimmed unique names.
func ParseCommands(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		c := strings.TrimSpace(part)
		if c == "" {
			continue
		}
		key := strings.ToLower(c)
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}
