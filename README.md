# pathdoctor

[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20amd64%20%7C%20arm64-0078D4?logo=windows)](https://github.com/Kut1nashi/pathdoctor)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](#architecture)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

English | [简体中文](README_CN.md)

A zero-dependency, single-binary Windows `PATH` health auditor, super `which`, `WindowsApps` stub detector, safe cleaner, and registry snapshot rollback CLI written in pure Go (direct Win32 `advapi32.dll` / `user32.dll` / `kernel32.dll` calls, zero CGO).

## Why `pathdoctor` Instead of `setx` and `where.exe`?

| Pain Point | `setx.exe` / `where.exe` | `pathdoctor` |
|---|---|---|
| 1024-char truncation | `setx` **silently truncates** `PATH` at 1024 characters | Warns at `>1024` chars (`WARN`) and `>2048` chars (`CRITICAL`); writes directly via `RegSetValueExW` with no truncation |
| `%VAR%` expansion loss | `setx` flattens `%USERPROFILE%` / `%SYSTEMROOT%` or writes `REG_SZ` | Preserves raw `%VAR%` entries and keeps/upgrades registry value type to `REG_EXPAND_SZ` |
| No undo | One typo destroys your `PATH` permanently | Mandatory JSON snapshot saved to `%LOCALAPPDATA%\pathdoctor\snapshots\` before every `--yes` write + one-command `snapshot restore` |
| `where.exe` blind spots | Only lists raw paths; doesn't tell you which layer won or why `python` opens Microsoft Store | Full `#1 ACTIVE` vs `#N SHADOWED` ranking, `Machine`/`User`/`Process-only` attribution, file size, and **0-byte `WindowsApps` App Execution Alias stub detection** |
| Immediate effect | Registry edits often require logging out | Broadcasts `WM_SETTINGCHANGE` (`"Environment"`) via `SendMessageTimeoutW` |
| System safety | Easy to corrupt `HKLM` accidentally | `clean`, `add`, `remove`, and `restore` **only ever target User (`HKCU`) `PATH`** and default to `--dry-run` |

## Installation

Download the latest single-file executable from [GitHub Releases](https://github.com/Kut1nashi/pathdoctor/releases) (`pathdoctor-windows-amd64.exe` or `pathdoctor-windows-arm64.exe`), install via Go, or build from source:

```powershell
go install github.com/Kut1nashi/pathdoctor/cmd/pathdoctor@latest
```

Or build from source:

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o dist/pathdoctor.exe ./cmd/pathdoctor
```

Requires Go 1.22+. Zero third-party dependencies.

## Usage

### 1. Full-Stack `PATH` Audit (Read-Only)

```powershell
pathdoctor doctor
pathdoctor doctor --json
pathdoctor doctor --markdown --no-color
pathdoctor doctor --check-cmds python,node,git,uv,ruff
```

Checks all 7 diagnostic rules across `Machine`, `User`, and `Process` layers:

- `DEAD_DIR` — Directory no longer exists on disk (left behind by uninstalled tools)
- `DUPLICATE` — Intra-layer duplicate or `User` entry duplicating `Machine` (case-insensitive, normalized slashes/quotes)
- `NOT_A_DIR` — Entry points to a file (e.g. `tool.exe`) instead of its parent directory
- `EMPTY_OR_QUOTED` — Empty `;;` segments or unnecessary double quotes
- `LENGTH_RISK` — Warns at `>1024` chars (`setx` truncation disaster) and `CRITICAL` at `>2048` chars
- `TYPE_MISMATCH` — Registry value stored as `REG_SZ` while containing `%VAR%` references
- `SHADOW_CONFLICT` — Scans high-frequency developer commands (20 built-in defaults + `--check-cmds`) and flags multi-binary shadow chains and Microsoft Store 0-byte `WindowsApps` stubs

### 2. Super `which`

```powershell
pathdoctor which python node git go --all
pathdoctor which python --json
```

Sample output (sanitized from a real Windows machine):

```text
pathdoctor — Windows PATH Health Report
======================================================

Layers:
  Machine   type=REG_EXPAND_SZ  entries=23   chars=857
  User      type=REG_SZ         entries=8    chars=458
  Process   type=-              entries=35   chars=1577

Findings: (0 critical, 6 warn, 0 info)
------------------------------------------------------
  [WARN    ] DEAD_DIR         (User) Directory does not exist on disk (User): D:\old-tool\bin
       -> Run `pathdoctor clean` to remove dead directories left behind by uninstalled software
  [WARN    ] SHADOW_CONFLICT  (Machine) Command `python` has 2 matches including a WindowsApps stub; #1 active is C:\Python314\python.exe
       #1 ACTIVE   [Machine     ] C:\Python314\python.exe (106208 bytes)
       #2 SHADOWED [User        ] C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python.exe (0 bytes) [STUB: Microsoft Store App Execution Alias (0-byte WindowsApps stub)]
       -> Reorder PATH or run `pathdoctor which python --all` to inspect the full shadow chain
  [WARN    ] SHADOW_CONFLICT  (User) Command `python3` resolves only to a Microsoft Store App Execution Alias stub (C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python3.exe)
       #1 ACTIVE   [User        ] C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python3.exe (0 bytes) [STUB: Microsoft Store App Execution Alias (0-byte WindowsApps stub)]
       -> Install the real tool or disable the App Execution Alias in Windows Settings
  [WARN    ] SHADOW_CONFLICT  (Machine) Command `java` resolves to 3 executables; #1 (C:\Program Files\Common Files\Oracle\Java\javapath\java.exe) shadows 2 lower-priority match(es)
       #1 ACTIVE   [Machine     ] C:\Program Files\Common Files\Oracle\Java\javapath\java.exe (634168 bytes)
       #2 SHADOWED [Machine     ] C:\Program Files (x86)\Common Files\Oracle\Java\java8path\java.exe (1488472 bytes)
       #3 SHADOWED [Machine     ] C:\Program Files (x86)\Common Files\Oracle\Java\javapath\java.exe (291968 bytes)
       -> Reorder PATH or run `pathdoctor which java --all` to inspect the full shadow chain
```

### 3. Safe Cleanup (Dry-Run by Default)

```powershell
# Preview only (zero registry writes)
pathdoctor clean --dry-run

# Apply to User (HKCU) PATH after saving an automatic backup snapshot
pathdoctor clean --yes

# Keep missing directories, only deduplicate and normalize
pathdoctor clean --keep-dead --yes
```

### 4. Safe `add` / `remove`

```powershell
pathdoctor add "%USERPROFILE%\.local\bin" --prepend --dry-run
pathdoctor add "%USERPROFILE%\.local\bin" --prepend --yes
pathdoctor remove "D:\old-tool\bin" --yes
```

### 5. Snapshot Backup & Rollback

```powershell
pathdoctor snapshot save --reason "before installing sdk"
pathdoctor snapshot list
pathdoctor snapshot restore C:\Users\alice\AppData\Local\pathdoctor\snapshots\path-snapshot-20261229-220500.000.json --dry-run
pathdoctor snapshot restore C:\Users\alice\AppData\Local\pathdoctor\snapshots\path-snapshot-20261229-220500.000.json --yes
```

## Architecture

- `cmd/pathdoctor` — CLI entrypoint and flag parsing (supports flags before or after positional arguments)
- `internal/store` — `Store` interface, path normalization/expansion, direct Win32 registry implementation (`advapi32.dll`, `user32.dll`, `kernel32.dll`), and isolated in-memory `MockStore`
- `internal/which` — Windows `PATHEXT`-aware executable locator with layer attribution and `WindowsApps` reparse/0-byte stub detection
- `internal/diagnose` — Full-stack rule engine (`DEAD_DIR`, `DUPLICATE`, `NOT_A_DIR`, `EMPTY_OR_QUOTED`, `LENGTH_RISK`, `TYPE_MISMATCH`, `SHADOW_CONFLICT`)
- `internal/snapshot` — JSON snapshot persistence under `%LOCALAPPDATA%\pathdoctor\snapshots\`
- `internal/ops` — Safe `clean` / `add` / `remove` / `restore` planners and executors (dry-run default, mandatory pre-write snapshot, `%VAR%` preservation)
- `internal/render` — ANSI/no-color terminal, Markdown, and JSON renderers

## Testing

All tests run strictly against an in-memory `MockStore` and `t.TempDir()`, never touching the host registry:

```powershell
go vet ./...
go test -v -count=1 ./...
```

## License

MIT License — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi).
