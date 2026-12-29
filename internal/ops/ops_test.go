package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/pathdoctor/internal/ops"
	"github.com/Kut1nashi/pathdoctor/internal/store"
)

func TestCleanDryRunAndApplyPreservesEnvVars(t *testing.T) {
	root := t.TempDir()
	snapDir := filepath.Join(root, "snaps")
	machineDir := filepath.Join(root, "machine")
	cargoDir := filepath.Join(root, "cargo", "bin")
	deadDir := filepath.Join(root, "dead")

	if err := os.MkdirAll(machineDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cargoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ms := store.NewMockStore()
	ms.Env["CARGO_HOME"] = filepath.Join(root, "cargo")
	ms.Machine = store.RegPathValue{Raw: machineDir, Type: store.RegExpandSZ, Exists: true}

	originalUser := strings.Join([]string{
		`%CARGO_HOME%\bin\`,
		"",
		strings.ToUpper(machineDir) + `\`,
		cargoDir, // duplicate of %CARGO_HOME%\bin after expansion!
		deadDir,
	}, ";")
	ms.User = store.RegPathValue{Raw: originalUser, Type: store.RegSZ, Exists: true}

	// 1. Dry-run must NOT modify store or broadcast.
	dryPlan, err := ops.Clean(ms, ops.CleanOptions{Apply: false, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("Clean dry-run failed: %v", err)
	}
	if ms.WriteCalls != 0 || ms.BroadcastCalls != 0 {
		t.Fatalf("dry-run mutated store! writes=%d broadcasts=%d", ms.WriteCalls, ms.BroadcastCalls)
	}
	if dryPlan.AfterRaw != `%CARGO_HOME%\bin` {
		t.Fatalf("expected %%CARGO_HOME%%\\bin preserved, got %q", dryPlan.AfterRaw)
	}
	if dryPlan.AfterType != store.RegExpandSZ {
		t.Fatalf("expected auto-upgrade to REG_EXPAND_SZ, got %s", dryPlan.AfterType)
	}

	// 2. Apply must save snapshot, write HKCU with REG_EXPAND_SZ, and broadcast.
	applyPlan, err := ops.Clean(ms, ops.CleanOptions{Apply: true, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("Clean apply failed: %v", err)
	}
	if !applyPlan.Applied || applyPlan.SnapshotPath == "" {
		t.Fatalf("expected applied plan with snapshot, got %+v", applyPlan)
	}
	if ms.WriteCalls != 1 || ms.BroadcastCalls != 1 {
		t.Fatalf("expected 1 write + 1 broadcast, got %d / %d", ms.WriteCalls, ms.BroadcastCalls)
	}
	if ms.User.Raw != `%CARGO_HOME%\bin` || ms.User.Type != store.RegExpandSZ {
		t.Fatalf("unexpected cleaned user PATH: %+v", ms.User)
	}

	// 3. Restore must recover original User PATH verbatim.
	restorePlan, err := ops.Restore(ms, applyPlan.SnapshotPath, ops.ModifyOptions{Apply: true, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if !restorePlan.Applied {
		t.Fatalf("expected restore applied")
	}
	if ms.User.Raw != originalUser || ms.User.Type != store.RegSZ {
		t.Fatalf("restore mismatch: got %+v want raw=%q type=REG_SZ", ms.User, originalUser)
	}
}

func TestAddAndRemoveRoundTrip(t *testing.T) {
	root := t.TempDir()
	snapDir := filepath.Join(root, "snaps")
	dirA := filepath.Join(root, "a")
	dirB := filepath.Join(root, "b")

	ms := store.NewMockStore()
	ms.User = store.RegPathValue{Raw: dirA, Type: store.RegExpandSZ, Exists: true}

	// Prepend dirB.
	addPlan, err := ops.Add(ms, dirB+`\`, ops.ModifyOptions{Apply: true, Prepend: true, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if !addPlan.Applied || ms.User.Raw != dirB+";"+dirA {
		t.Fatalf("unexpected User PATH after prepend add: %q", ms.User.Raw)
	}

	// Duplicate add is a no-op.
	dupPlan, err := ops.Add(ms, strings.ToUpper(dirB), ops.ModifyOptions{Apply: true, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("duplicate Add failed: %v", err)
	}
	if dupPlan.Applied {
		t.Fatalf("duplicate Add should not apply")
	}

	// Remove dirB.
	remPlan, err := ops.Remove(ms, strings.ToUpper(dirB)+`\`, ops.ModifyOptions{Apply: true, SnapshotDir: snapDir})
	if err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if !remPlan.Applied || ms.User.Raw != dirA {
		t.Fatalf("unexpected User PATH after remove: %q", ms.User.Raw)
	}
}
