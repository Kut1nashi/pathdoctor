package ops

import (
	"fmt"
	"strings"

	"github.com/Kut1nashi/pathdoctor/internal/snapshot"
	"github.com/Kut1nashi/pathdoctor/internal/store"
)

// Change describes one planned or applied modification to a User PATH entry.
type Change struct {
	Action   string `json:"action"` // keep, remove, normalize, add
	Raw      string `json:"raw"`
	Result   string `json:"result,omitempty"`
	Expanded string `json:"expanded,omitempty"`
	Reason   string `json:"reason"`
}

// Plan represents the preview or execution result of clean/add/remove/restore.
type Plan struct {
	Operation    string        `json:"operation"`
	DryRun       bool          `json:"dry_run"`
	Applied      bool          `json:"applied"`
	BeforeRaw    string        `json:"before_raw"`
	BeforeType   store.RegType `json:"before_type"`
	AfterRaw     string        `json:"after_raw"`
	AfterType    store.RegType `json:"after_type"`
	BeforeCount  int           `json:"before_count"`
	AfterCount   int           `json:"after_count"`
	BeforeLen    int           `json:"before_len"`
	AfterLen     int           `json:"after_len"`
	SnapshotPath string        `json:"snapshot_path,omitempty"`
	Changes      []Change      `json:"changes"`
}

// CleanOptions configures Clean.
type CleanOptions struct {
	Apply       bool
	KeepDead    bool
	SnapshotDir string
}

// ModifyOptions configures Add and Remove.
type ModifyOptions struct {
	Apply       bool
	Prepend     bool
	SnapshotDir string
}

// Clean plans and optionally applies safe cleanup on User (HKCU) PATH only.
// It removes empty segments, normalizes quotes/trailing slashes while preserving %VAR%,
// deduplicates within User and against Machine, and removes dead directories unless KeepDead is set.
func Clean(st store.Store, opts CleanOptions) (Plan, error) {
	machineVal, err := st.ReadMachinePath()
	if err != nil {
		return Plan{}, fmt.Errorf("read Machine PATH: %w", err)
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return Plan{}, fmt.Errorf("read User PATH: %w", err)
	}

	machineSeen := make(map[string]bool)
	for _, e := range store.ParseEntries(machineVal.Raw, store.LayerMachine, st) {
		if !e.Empty && e.Norm != "" {
			machineSeen[e.Norm] = true
		}
	}

	userEntries := store.ParseEntries(userVal.Raw, store.LayerUser, st)
	userSeen := make(map[string]bool)

	var kept []string
	var changes []Change

	for _, e := range userEntries {
		if e.Empty {
			changes = append(changes, Change{
				Action: "remove",
				Raw:    e.Raw,
				Reason: "empty segment",
			})
			continue
		}

		if machineSeen[e.Norm] {
			changes = append(changes, Change{
				Action:   "remove",
				Raw:      e.Raw,
				Expanded: e.Expanded,
				Reason:   "duplicates Machine PATH",
			})
			continue
		}

		if userSeen[e.Norm] {
			changes = append(changes, Change{
				Action:   "remove",
				Raw:      e.Raw,
				Expanded: e.Expanded,
				Reason:   "duplicate within User PATH",
			})
			continue
		}

		// Preserve entries with unresolved %VAR% safely.
		if !opts.KeepDead && !store.ContainsEnvVar(e.Expanded) {
			info, statErr := st.Stat(e.Expanded)
			if statErr != nil {
				changes = append(changes, Change{
					Action:   "remove",
					Raw:      e.Raw,
					Expanded: e.Expanded,
					Reason:   "dead directory (does not exist on disk)",
				})
				continue
			}
			if !info.IsDir() {
				changes = append(changes, Change{
					Action:   "remove",
					Raw:      e.Raw,
					Expanded: e.Expanded,
					Reason:   "points to a file instead of a directory",
				})
				continue
			}
		}

		userSeen[e.Norm] = true
		cleaned := store.TrimTrailingSlashForDisplay(e.Raw)
		if cleaned != e.Raw {
			changes = append(changes, Change{
				Action:   "normalize",
				Raw:      e.Raw,
				Result:   cleaned,
				Expanded: e.Expanded,
				Reason:   "stripped unnecessary quotes/whitespace/trailing backslash (kept %VAR% intact)",
			})
		} else {
			changes = append(changes, Change{
				Action:   "keep",
				Raw:      e.Raw,
				Result:   cleaned,
				Expanded: e.Expanded,
				Reason:   "valid",
			})
		}
		kept = append(kept, cleaned)
	}

	afterRaw := store.JoinPath(kept)
	afterType := store.PreferredWriteType(afterRaw, userVal.Type)

	plan := Plan{
		Operation:   "clean",
		DryRun:      !opts.Apply,
		BeforeRaw:   userVal.Raw,
		BeforeType:  userVal.Type,
		AfterRaw:    afterRaw,
		AfterType:   afterType,
		BeforeCount: len(userEntries),
		AfterCount:  len(kept),
		BeforeLen:   len(userVal.Raw),
		AfterLen:    len(afterRaw),
		Changes:     changes,
	}

	if opts.Apply {
		if err := applyUserChange(st, &plan, opts.SnapshotDir, "clean"); err != nil {
			return plan, err
		}
	}
	return plan, nil
}

// Add appends or prepends dir to User (HKCU) PATH, preventing duplicates and keeping %VAR% intact.
func Add(st store.Store, dir string, opts ModifyOptions) (Plan, error) {
	cleaned := store.TrimTrailingSlashForDisplay(dir)
	if cleaned == "" {
		return Plan{}, fmt.Errorf("directory path cannot be empty")
	}

	machineVal, err := st.ReadMachinePath()
	if err != nil {
		return Plan{}, fmt.Errorf("read Machine PATH: %w", err)
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return Plan{}, fmt.Errorf("read User PATH: %w", err)
	}

	targetExpanded := st.ExpandEnv(cleaned)
	targetNorm := store.NormalizePath(targetExpanded)

	userEntries := store.ParseEntries(userVal.Raw, store.LayerUser, st)
	machineEntries := store.ParseEntries(machineVal.Raw, store.LayerMachine, st)

	plan := Plan{
		Operation:   "add",
		DryRun:      !opts.Apply,
		BeforeRaw:   userVal.Raw,
		BeforeType:  userVal.Type,
		BeforeCount: len(userEntries),
		BeforeLen:   len(userVal.Raw),
	}

	// Refuse duplicate in User or Machine PATH.
	for _, e := range userEntries {
		if !e.Empty && e.Norm == targetNorm {
			plan.AfterRaw = userVal.Raw
			plan.AfterType = userVal.Type
			plan.AfterCount = len(userEntries)
			plan.AfterLen = len(userVal.Raw)
			plan.Changes = []Change{{Action: "keep", Raw: cleaned, Expanded: targetExpanded, Reason: "already present in User PATH"}}
			return plan, nil
		}
	}
	for _, e := range machineEntries {
		if !e.Empty && e.Norm == targetNorm {
			plan.AfterRaw = userVal.Raw
			plan.AfterType = userVal.Type
			plan.AfterCount = len(userEntries)
			plan.AfterLen = len(userVal.Raw)
			plan.Changes = []Change{{Action: "keep", Raw: cleaned, Expanded: targetExpanded, Reason: "already present in Machine PATH"}}
			return plan, nil
		}
	}

	var next []string
	if opts.Prepend {
		next = append(next, cleaned)
	}
	for _, e := range userEntries {
		next = append(next, e.Raw)
	}
	if !opts.Prepend {
		next = append(next, cleaned)
	}

	afterRaw := store.JoinPath(next)
	afterType := store.PreferredWriteType(afterRaw, userVal.Type)

	mode := "append"
	if opts.Prepend {
		mode = "prepend"
	}
	plan.AfterRaw = afterRaw
	plan.AfterType = afterType
	plan.AfterCount = len(next)
	plan.AfterLen = len(afterRaw)
	plan.Changes = []Change{{
		Action:   "add",
		Raw:      dir,
		Result:   cleaned,
		Expanded: targetExpanded,
		Reason:   fmt.Sprintf("%s to User PATH", mode),
	}}

	if opts.Apply {
		if err := applyUserChange(st, &plan, opts.SnapshotDir, "add"); err != nil {
			return plan, err
		}
	}
	return plan, nil
}

// Remove deletes matching entries from User (HKCU) PATH using normalized comparison.
func Remove(st store.Store, dir string, opts ModifyOptions) (Plan, error) {
	cleaned := store.TrimTrailingSlashForDisplay(dir)
	if cleaned == "" {
		return Plan{}, fmt.Errorf("directory path cannot be empty")
	}
	userVal, err := st.ReadUserPath()
	if err != nil {
		return Plan{}, fmt.Errorf("read User PATH: %w", err)
	}

	targetExpanded := st.ExpandEnv(cleaned)
	targetNorm := store.NormalizePath(targetExpanded)
	targetRawNorm := store.NormalizePath(cleaned)

	userEntries := store.ParseEntries(userVal.Raw, store.LayerUser, st)
	var kept []string
	var changes []Change
	removed := 0

	for _, e := range userEntries {
		rawNorm := store.NormalizePath(e.Trimmed)
		if !e.Empty && (e.Norm == targetNorm || rawNorm == targetRawNorm) {
			removed++
			changes = append(changes, Change{
				Action:   "remove",
				Raw:      e.Raw,
				Expanded: e.Expanded,
				Reason:   "matched remove target",
			})
			continue
		}
		kept = append(kept, e.Raw)
	}

	afterRaw := store.JoinPath(kept)
	afterType := store.PreferredWriteType(afterRaw, userVal.Type)

	plan := Plan{
		Operation:   "remove",
		DryRun:      !opts.Apply,
		BeforeRaw:   userVal.Raw,
		BeforeType:  userVal.Type,
		AfterRaw:    afterRaw,
		AfterType:   afterType,
		BeforeCount: len(userEntries),
		AfterCount:  len(kept),
		BeforeLen:   len(userVal.Raw),
		AfterLen:    len(afterRaw),
		Changes:     changes,
	}

	if removed == 0 {
		plan.Changes = append(plan.Changes, Change{
			Action:   "keep",
			Raw:      dir,
			Expanded: targetExpanded,
			Reason:   "not found in User PATH",
		})
		return plan, nil
	}

	if opts.Apply {
		if err := applyUserChange(st, &plan, opts.SnapshotDir, "remove"); err != nil {
			return plan, err
		}
	}
	return plan, nil
}

// Restore restores User (HKCU) PATH from a snapshot JSON file.
func Restore(st store.Store, snapshotPath string, opts ModifyOptions) (Plan, error) {
	snap, err := snapshot.Load(snapshotPath)
	if err != nil {
		return Plan{}, err
	}
	curUser, err := st.ReadUserPath()
	if err != nil {
		return Plan{}, fmt.Errorf("read current User PATH: %w", err)
	}

	beforeEntries := store.SplitPath(curUser.Raw)
	afterEntries := store.SplitPath(snap.User.Raw)
	afterType := snap.User.Type
	if afterType == store.RegNone || afterType == "" {
		afterType = store.PreferredWriteType(snap.User.Raw, curUser.Type)
	}

	plan := Plan{
		Operation:   "restore",
		DryRun:      !opts.Apply,
		BeforeRaw:   curUser.Raw,
		BeforeType:  curUser.Type,
		AfterRaw:    snap.User.Raw,
		AfterType:   afterType,
		BeforeCount: len(beforeEntries),
		AfterCount:  len(afterEntries),
		BeforeLen:   len(curUser.Raw),
		AfterLen:    len(snap.User.Raw),
		Changes: []Change{{
			Action: "restore",
			Raw:    curUser.Raw,
			Result: snap.User.Raw,
			Reason: fmt.Sprintf("restore User PATH from %s", snapshotPath),
		}},
	}

	if opts.Apply {
		if err := applyUserChange(st, &plan, opts.SnapshotDir, "before-restore"); err != nil {
			return plan, err
		}
	}
	return plan, nil
}

func applyUserChange(st store.Store, plan *Plan, snapshotDir, reason string) error {
	// Skip writing if nothing changed (unless type mismatch needs fixing).
	if plan.BeforeRaw == plan.AfterRaw && plan.BeforeType == plan.AfterType {
		plan.Applied = false
		return nil
	}

	// Mandatory snapshot before modifying HKCU\Environment\Path.
	snapPath, _, err := snapshot.Save(st, snapshotDir, "auto-backup:"+reason)
	if err != nil {
		return fmt.Errorf("mandatory pre-write snapshot failed (aborted, registry untouched): %w", err)
	}
	plan.SnapshotPath = snapPath

	if err := st.WriteUserPath(plan.AfterRaw, plan.AfterType); err != nil {
		return fmt.Errorf("write User PATH failed (snapshot saved at %s): %w", snapPath, err)
	}
	if err := st.BroadcastEnvChange(); err != nil {
		plan.Applied = true
		return fmt.Errorf("User PATH updated (snapshot saved at %s), but WM_SETTINGCHANGE broadcast failed: %w", snapPath, err)
	}
	plan.Applied = true
	return nil
}

// HasActionableChanges reports whether a plan would modify User PATH.
func (p Plan) HasActionableChanges() bool {
	if p.BeforeRaw != p.AfterRaw || p.BeforeType != p.AfterType {
		return true
	}
	for _, c := range p.Changes {
		if strings.EqualFold(c.Action, "remove") || strings.EqualFold(c.Action, "add") || strings.EqualFold(c.Action, "normalize") || strings.EqualFold(c.Action, "restore") {
			return true
		}
	}
	return false
}
