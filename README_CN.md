# pathdoctor

[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20amd64%20%7C%20arm64-0078D4?logo=windows)](https://github.com/Kut1nashi/pathdoctor)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](#架构设计)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文

零第三方依赖、零CGO、单文件原生Windows `PATH`环境变量全栈体检工具。集成超级`which`可执行文件遮蔽定位、`WindowsApps`0字节假壳告警、`setx`1024字符/2048字符截断预警、安全去重清理与注册表快照回滚，底层直接调用Win32 `advapi32.dll` / `user32.dll` / `kernel32.dll`。

## 为什么比`setx`和`where.exe`更安全强大？

| 痛点 | `setx.exe` / `where.exe` | `pathdoctor` |
|---|---|---|
| 1024字符静默截断 | `setx`会在1024字符处**静默截断**`PATH` | 超过1024字符给出`WARN`、超过2048字符给出`CRITICAL`；直接走`RegSetValueExW`写入，无截断风险 |
| `%VAR%`变量展开丢失 | `setx`容易把`%USERPROFILE%`写死或存为`REG_SZ` | 保留原始`%VAR%`写法，写入含变量值时自动保持/升级为`REG_EXPAND_SZ` |
| 无撤销回滚 | 误改一次`PATH`难以恢复 | 每次`--yes`写入前**强制自动备份JSON快照**到`%LOCALAPPDATA%\pathdoctor\snapshots\`，支持一键`snapshot restore` |
| `where.exe`信息不足 | 仅打印路径，看不出谁生效、来自哪一层、是否假壳 | 标注`#1 ACTIVE`与`#N SHADOWED`优先级、来源层（`Machine`/`User`/`Process-only`）、文件大小及**Microsoft Store 0字节`WindowsApps`假壳** |
| 即时生效 | 手动改注册表后常需注销 | 通过`SendMessageTimeoutW`广播`WM_SETTINGCHANGE("Environment")`，新开终端立即生效 |
| 系统级保护 | 容易误改`HKLM` | `clean`/`add`/`remove`/`restore`默认仅作用于用户级`HKCU`，且默认`--dry-run`预览 |

## 安装与构建

可直接前往[GitHub Releases](https://github.com/Kut1nashi/pathdoctor/releases)下载预编译单文件（`pathdoctor-windows-amd64.exe`或`pathdoctor-windows-arm64.exe`），或使用Go直接安装：

```powershell
go install github.com/Kut1nashi/pathdoctor/cmd/pathdoctor@latest
```

或本地从源码构建：

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o dist/pathdoctor.exe ./cmd/pathdoctor
```

要求Go 1.22+，零外部依赖。

## 使用方法

### 1.全栈只读体检`doctor`

```powershell
pathdoctor doctor
pathdoctor doctor --json
pathdoctor doctor --markdown --no-color
pathdoctor doctor --check-cmds python,node,git,uv,ruff
```

内置7大诊断规则，覆盖`Machine`、`User`与`Process`三层：

- `DEAD_DIR`：目录在磁盘上已不存在（卸载软件残留垃圾）
- `DUPLICATE`：同层重复或User层重复Machine层（大小写不敏感，归一化尾部反斜杠与引号）
- `NOT_A_DIR`：`PATH`误填了某个`.exe`文件路径而非所在目录
- `EMPTY_OR_QUOTED`：多余空分号`;;`或不必要双引号
- `LENGTH_RISK`：长度超过1024字符（`WARN`，触发`setx`截断）或超过2048字符（`CRITICAL`）
- `TYPE_MISMATCH`：注册表类型为`REG_SZ`但包含`%VAR%`变量引用，Windows不会展开
- `SHADOW_CONFLICT`：按真实`PATHEXT`优先级扫描高频开发命令（内置20个常见命令，支持`--check-cmds`扩展），列出遮蔽链并高亮`WindowsApps`0字节App Execution Alias假壳

### 2.超级`which`命令定位

```powershell
pathdoctor which python node git go --all
pathdoctor which python --json
```

真实运行输出示例（已对用户名与本地路径脱敏）：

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

### 3.安全清理（默认`--dry-run`预览）

```powershell
# 仅预览清理方案，不写入注册表
pathdoctor clean --dry-run

# 自动保存快照后再写入HKCU用户级PATH并广播生效
pathdoctor clean --yes

# 保留不存在的目录，仅做去重和规范化
pathdoctor clean --keep-dead --yes
```

### 4.安全增删目录

```powershell
pathdoctor add "%USERPROFILE%\.local\bin" --prepend --dry-run
pathdoctor add "%USERPROFILE%\.local\bin" --prepend --yes
pathdoctor remove "D:\old-tool\bin" --yes
```

### 5.快照备份与回滚

```powershell
pathdoctor snapshot save --reason "before installing sdk"
pathdoctor snapshot list
pathdoctor snapshot restore C:\Users\alice\AppData\Local\pathdoctor\snapshots\path-snapshot-20261229-220500.000.json --dry-run
pathdoctor snapshot restore C:\Users\alice\AppData\Local\pathdoctor\snapshots\path-snapshot-20261229-220500.000.json --yes
```

## 架构设计

- `cmd/pathdoctor`：CLI入口与参数解析（支持选项放在位置参数前后）
- `internal/store`：`Store`接口、路径归一化/变量展开、纯Go Win32注册表实现与内存`MockStore`
- `internal/which`：`PATHEXT`优先级解析、层级归属标注与`WindowsApps`假壳/重解析点检测
- `internal/diagnose`：全维度诊断规则引擎（7大规则）
- `internal/snapshot`：JSON快照存取（默认位于`%LOCALAPPDATA%\pathdoctor\snapshots\`）
- `internal/ops`：`clean`/`add`/`remove`/`restore`规划与执行（默认预览、写前强制备份、保留`%VAR%`）
- `internal/render`：终端彩色/无色、Markdown与JSON输出渲染

## 测试

所有单元测试均运行在内存`MockStore`与`t.TempDir()`中，绝不修改宿主机真实注册表：

```powershell
go vet ./...
go test -v -count=1 ./...
```

## 许可证

MIT License — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi)。
