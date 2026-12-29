package which_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kut1nashi/pathdoctor/internal/store"
	"github.com/Kut1nashi/pathdoctor/internal/which"
)

func writeFakeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLocatePriorityAndPathExt(t *testing.T) {
	root := t.TempDir()
	machineDir := filepath.Join(root, "machine")
	userDir := filepath.Join(root, "user")
	procDir := filepath.Join(root, "proc")

	writeFakeFile(t, filepath.Join(machineDir, "tool.cmd"), []byte("@echo machine"))
	writeFakeFile(t, filepath.Join(machineDir, "tool.exe"), []byte("MZ-machine"))
	writeFakeFile(t, filepath.Join(userDir, "tool.exe"), []byte("MZ-user"))
	writeFakeFile(t, filepath.Join(procDir, "tool.bat"), []byte("@echo proc"))

	ms := store.NewMockStore()
	ms.Machine = store.RegPathValue{Raw: machineDir, Type: store.RegExpandSZ, Exists: true}
	ms.User = store.RegPathValue{Raw: userDir, Type: store.RegExpandSZ, Exists: true}
	ms.Process = machineDir + ";" + userDir + ";" + procDir
	ms.Ext = ".EXE;.CMD;.BAT"

	res, err := which.Locate(ms, "tool", true)
	if err != nil {
		t.Fatalf("Locate failed: %v", err)
	}
	if len(res.Matches) != 4 {
		t.Fatalf("expected 4 matches, got %d: %+v", len(res.Matches), res.Matches)
	}

	// #1 should be machineDir\tool.exe (Machine comes first, .EXE beats .CMD).
	if !res.Matches[0].Active || res.Matches[0].Rank != 1 || res.Matches[0].Layer != which.SourceMachine || res.Matches[0].Ext != ".exe" {
		t.Errorf("unexpected #1 match: %+v", res.Matches[0])
	}
	if res.Matches[1].Layer != which.SourceMachine || res.Matches[1].Ext != ".cmd" {
		t.Errorf("unexpected #2 match: %+v", res.Matches[1])
	}
	if res.Matches[2].Layer != which.SourceUser || res.Matches[2].Ext != ".exe" {
		t.Errorf("unexpected #3 match: %+v", res.Matches[2])
	}
	if res.Matches[3].Layer != which.SourceProcessOnly || res.Matches[3].Ext != ".bat" {
		t.Errorf("unexpected #4 match: %+v", res.Matches[3])
	}

	// all=false returns only #1.
	single, err := which.Locate(ms, "tool", false)
	if err != nil {
		t.Fatalf("Locate(all=false) failed: %v", err)
	}
	if len(single.Matches) != 1 || !single.Matches[0].Active {
		t.Fatalf("expected single active match, got %+v", single.Matches)
	}
}

func TestDetectWindowsAppsStub(t *testing.T) {
	root := t.TempDir()
	winApps := filepath.Join(root, "LocalAppData", "Microsoft", "WindowsApps")
	realPy := filepath.Join(root, "Python312")

	stubExe := filepath.Join(winApps, "python.exe")
	realExe := filepath.Join(realPy, "python.exe")
	writeFakeFile(t, stubExe, nil) // 0-byte App Execution Alias simulation
	writeFakeFile(t, realExe, []byte("MZ-real-python-binary"))

	ms := store.NewMockStore()
	ms.Machine = store.RegPathValue{Raw: winApps, Type: store.RegExpandSZ, Exists: true}
	ms.User = store.RegPathValue{Raw: realPy, Type: store.RegExpandSZ, Exists: true}
	ms.Ext = ".EXE"

	res, err := which.Locate(ms, "python", true)
	if err != nil {
		t.Fatalf("Locate failed: %v", err)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("expected 2 matches, got %d", len(res.Matches))
	}
	if !res.Matches[0].IsWindowsApps || !res.Matches[0].IsStub || res.Matches[0].Size != 0 {
		t.Errorf("expected #1 to be flagged as WindowsApps 0-byte stub, got %+v", res.Matches[0])
	}
	if res.Matches[1].IsStub || res.Matches[1].IsWindowsApps {
		t.Errorf("expected #2 to be real binary, got %+v", res.Matches[1])
	}
}
