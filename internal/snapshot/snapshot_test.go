package snapshot_test

import (
	"testing"

	"github.com/Kut1nashi/pathdoctor/internal/snapshot"
	"github.com/Kut1nashi/pathdoctor/internal/store"
)

func TestSaveLoadList(t *testing.T) {
	dir := t.TempDir()
	ms := store.NewMockStore()
	ms.Machine = store.RegPathValue{Raw: `C:\Windows\System32`, Type: store.RegExpandSZ, Exists: true}
	ms.User = store.RegPathValue{Raw: `%USERPROFILE%\.cargo\bin`, Type: store.RegExpandSZ, Exists: true}

	path, saved, err := snapshot.Save(ms, dir, "unit-test")
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if saved.User.Raw != ms.User.Raw || saved.User.Type != store.RegExpandSZ {
		t.Fatalf("unexpected saved snapshot: %+v", saved)
	}

	loaded, err := snapshot.Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.User.Raw != ms.User.Raw || loaded.Machine.Raw != ms.Machine.Raw {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}

	items, err := snapshot.List(dir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(items) != 1 || items[0].Reason != "unit-test" {
		t.Fatalf("unexpected list result: %+v", items)
	}
}
