package diagnose_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/pathdoctor/internal/diagnose"
	"github.com/Kut1nashi/pathdoctor/internal/store"
)

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWriteFile(t *testing.T, p string, data []byte) {
	t.Helper()
	mustMkdir(t, filepath.Dir(p))
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func hasFinding(r diagnose.Report, code diagnose.Code, sev diagnose.Severity) bool {
	for _, f := range r.Findings {
		if f.Code == code && (sev == "" || f.Severity == sev) {
			return true
		}
	}
	return false
}

func TestAllDiagnosticRules(t *testing.T) {
	root := t.TempDir()
	validDir := filepath.Join(root, "bin")
	deadDir := filepath.Join(root, "gone")
	exeFile := filepath.Join(validDir, "tool.exe")
	winApps := filepath.Join(root, "Microsoft", "WindowsApps")
	realPyDir := filepath.Join(root, "Python312")

	mustWriteFile(t, exeFile, []byte("MZ-tool"))
	mustWriteFile(t, filepath.Join(winApps, "python.exe"), nil) // 0-byte WindowsApps stub
	mustWriteFile(t, filepath.Join(realPyDir, "python.exe"), []byte("MZ-python"))

	ms := store.NewMockStore()
	ms.Env["MY_TOOLS"] = validDir
	ms.Ext = ".EXE;.CMD"

	// Machine: REG_SZ containing %MY_TOOLS% (TYPE_MISMATCH) + WindowsApps stub shadowing real python.
	ms.Machine = store.RegPathValue{
		Raw:    strings.Join([]string{"%MY_TOOLS%", winApps}, ";"),
		Type:   store.RegSZ,
		Exists: true,
	}

	// User: duplicate of Machine (case/slash normalized), intra-user dup, dead dir, file path,
	// empty segment, quoted segment, and real python dir.
	ms.User = store.RegPathValue{
		Raw: strings.Join([]string{
			strings.ToUpper(validDir) + `\`,
			"",
			`"` + realPyDir + `"`,
			realPyDir,
			deadDir,
			exeFile,
		}, ";"),
		Type:   store.RegExpandSZ,
		Exists: true,
	}

	r, err := diagnose.Run(ms, diagnose.Options{Commands: []string{"python"}})
	if err != nil {
		t.Fatalf("diagnose.Run failed: %v", err)
	}

	if !hasFinding(r, diagnose.CodeTypeMismatch, diagnose.SeverityCritical) {
		t.Errorf("expected CRITICAL TYPE_MISMATCH finding, got %+v", r.Findings)
	}
	if !hasFinding(r, diagnose.CodeDeadDir, diagnose.SeverityWarn) {
		t.Errorf("expected WARN DEAD_DIR finding, got %+v", r.Findings)
	}
	if !hasFinding(r, diagnose.CodeNotADir, diagnose.SeverityWarn) {
		t.Errorf("expected WARN NOT_A_DIR finding, got %+v", r.Findings)
	}
	if !hasFinding(r, diagnose.CodeDuplicate, diagnose.SeverityWarn) {
		t.Errorf("expected WARN DUPLICATE finding, got %+v", r.Findings)
	}
	if !hasFinding(r, diagnose.CodeEmptyOrQuoted, "") {
		t.Errorf("expected EMPTY_OR_QUOTED finding, got %+v", r.Findings)
	}
	if !hasFinding(r, diagnose.CodeShadowConflict, diagnose.SeverityCritical) {
		t.Errorf("expected CRITICAL SHADOW_CONFLICT (WindowsApps stub hijacking real python), got %+v", r.Findings)
	}
}

func TestLengthRiskThresholds(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, root)

	// >1024 triggers WARN.
	long1024 := strings.Repeat(root+";", (1100/len(root))+2)
	ms := store.NewMockStore()
	ms.User = store.RegPathValue{Raw: long1024, Type: store.RegExpandSZ, Exists: true}
	r, err := diagnose.Run(ms, diagnose.Options{Commands: []string{"nonexistent_cmd_xyz"}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(r, diagnose.CodeLengthRisk, diagnose.SeverityWarn) {
		t.Errorf("expected WARN LENGTH_RISK for len=%d", len(long1024))
	}

	// >2048 triggers CRITICAL.
	long2048 := strings.Repeat(root+";", (2150/len(root))+2)
	ms.User = store.RegPathValue{Raw: long2048, Type: store.RegExpandSZ, Exists: true}
	r, err = diagnose.Run(ms, diagnose.Options{Commands: []string{"nonexistent_cmd_xyz"}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(r, diagnose.CodeLengthRisk, diagnose.SeverityCritical) {
		t.Errorf("expected CRITICAL LENGTH_RISK for len=%d", len(long2048))
	}
}
