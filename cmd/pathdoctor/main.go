package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Kut1nashi/pathdoctor/internal/diagnose"
	"github.com/Kut1nashi/pathdoctor/internal/ops"
	"github.com/Kut1nashi/pathdoctor/internal/render"
	"github.com/Kut1nashi/pathdoctor/internal/snapshot"
	"github.com/Kut1nashi/pathdoctor/internal/store"
	"github.com/Kut1nashi/pathdoctor/internal/which"
)

var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], store.NewSystemStore()))
}

func run(args []string, st store.Store) int {
	if len(args) == 0 {
		printUsage()
		return 0
	}

	switch args[0] {
	case "doctor":
		return cmdDoctor(args[1:], st)
	case "which":
		return cmdWhich(args[1:], st)
	case "clean":
		return cmdClean(args[1:], st)
	case "add":
		return cmdAdd(args[1:], st)
	case "remove":
		return cmdRemove(args[1:], st)
	case "snapshot":
		return cmdSnapshot(args[1:], st)
	case "version", "--version", "-v":
		fmt.Printf("pathdoctor %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Print(`pathdoctor — Windows PATH health audit, super which, safe cleanup & snapshot rollback

Usage:
  pathdoctor doctor [--json] [--markdown] [--no-color] [--check-cmds cmd1,cmd2,...]
  pathdoctor which <cmd...> [--all] [--json] [--no-color]
  pathdoctor clean [--dry-run] [--yes] [--keep-dead] [--snapshot-dir <dir>] [--json] [--no-color]
  pathdoctor add <dir> [--prepend|--append] [--dry-run] [--yes] [--snapshot-dir <dir>] [--json] [--no-color]
  pathdoctor remove <dir> [--dry-run] [--yes] [--snapshot-dir <dir>] [--json] [--no-color]
  pathdoctor snapshot save [--snapshot-dir <dir>] [--reason <text>]
  pathdoctor snapshot list [--snapshot-dir <dir>] [--json]
  pathdoctor snapshot restore <file> [--dry-run] [--yes] [--snapshot-dir <dir>] [--json] [--no-color]
  pathdoctor version

Safety:
  - doctor and which are strictly read-only.
  - clean, add, remove, and restore default to --dry-run and only ever target User (HKCU) PATH.
  - Machine (HKLM) PATH is never modified.
  - Passing --yes always saves a JSON snapshot before writing to the registry.
`)
}

// hoistFlags moves recognized flag tokens before positional arguments so users can write
// both `which --all python` and `which python node --all`.
func hoistFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func cmdDoctor(args []string, st store.Store) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	asMD := fs.Bool("markdown", false, "output Markdown report")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	checkCmds := fs.String("check-cmds", "", "comma-separated extra/override commands for SHADOW_CONFLICT scan")
	if err := fs.Parse(hoistFlags(args, map[string]bool{"check-cmds": true})); err != nil {
		return 2
	}

	opts := diagnose.Options{}
	if *checkCmds != "" {
		opts.Commands = diagnose.ParseCommands(*checkCmds)
	}
	report, err := diagnose.Run(st, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		if err := render.WriteJSON(os.Stdout, report); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}
	if *asMD {
		render.WriteDoctorMarkdown(os.Stdout, report)
		return 0
	}
	render.WriteDoctor(os.Stdout, report, *noColor)
	return 0
}

func cmdWhich(args []string, st store.Store) int {
	fs := flag.NewFlagSet("which", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "show all matches including shadowed executables")
	asJSON := fs.Bool("json", false, "output JSON")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(hoistFlags(args, nil)); err != nil {
		return 2
	}

	cmds := fs.Args()
	if len(cmds) == 0 {
		fmt.Fprintln(os.Stderr, "error: which requires at least one command name")
		return 2
	}

	dirs, err := which.BuildSearchOrder(st)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	exts := store.ParsePathExt(st.PathExt())

	results := make([]which.Result, 0, len(cmds))
	anyMiss := false
	for _, c := range cmds {
		r := which.LocateWithOrder(st, c, dirs, exts, *showAll)
		if len(r.Matches) == 0 {
			anyMiss = true
		}
		results = append(results, r)
	}

	if *asJSON {
		if err := render.WriteJSON(os.Stdout, results); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if anyMiss {
			return 1
		}
		return 0
	}
	render.WriteWhich(os.Stdout, results, *noColor)
	if anyMiss {
		return 1
	}
	return 0
}

func cmdClean(args []string, st store.Store) int {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "preview changes without modifying registry (default when --yes is omitted)")
	yes := fs.Bool("yes", false, "apply changes to User (HKCU) PATH after saving a snapshot")
	keepDead := fs.Bool("keep-dead", false, "keep entries pointing to missing directories")
	snapDir := fs.String("snapshot-dir", "", "directory for automatic backup snapshots")
	asJSON := fs.Bool("json", false, "output JSON")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(hoistFlags(args, map[string]bool{"snapshot-dir": true})); err != nil {
		return 2
	}

	plan, err := ops.Clean(st, ops.CleanOptions{
		Apply:       *yes && !*dryRun,
		KeepDead:    *keepDead,
		SnapshotDir: *snapDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = render.WriteJSON(os.Stdout, plan)
		return 0
	}
	render.WritePlan(os.Stdout, plan, *noColor)
	return 0
}

func cmdAdd(args []string, st store.Store) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	prepend := fs.Bool("prepend", false, "insert at the beginning of User PATH")
	_ = fs.Bool("append", true, "append at the end of User PATH (default)")
	dryRun := fs.Bool("dry-run", false, "preview changes without modifying registry (default when --yes is omitted)")
	yes := fs.Bool("yes", false, "apply changes to User (HKCU) PATH after saving a snapshot")
	snapDir := fs.String("snapshot-dir", "", "directory for automatic backup snapshots")
	asJSON := fs.Bool("json", false, "output JSON")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(hoistFlags(args, map[string]bool{"snapshot-dir": true})); err != nil {
		return 2
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: add requires exactly one directory path")
		return 2
	}
	plan, err := ops.Add(st, fs.Arg(0), ops.ModifyOptions{
		Apply:       *yes && !*dryRun,
		Prepend:     *prepend,
		SnapshotDir: *snapDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = render.WriteJSON(os.Stdout, plan)
		return 0
	}
	render.WritePlan(os.Stdout, plan, *noColor)
	return 0
}

func cmdRemove(args []string, st store.Store) int {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "preview changes without modifying registry (default when --yes is omitted)")
	yes := fs.Bool("yes", false, "apply changes to User (HKCU) PATH after saving a snapshot")
	snapDir := fs.String("snapshot-dir", "", "directory for automatic backup snapshots")
	asJSON := fs.Bool("json", false, "output JSON")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(hoistFlags(args, map[string]bool{"snapshot-dir": true})); err != nil {
		return 2
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: remove requires exactly one directory path")
		return 2
	}
	plan, err := ops.Remove(st, fs.Arg(0), ops.ModifyOptions{
		Apply:       *yes && !*dryRun,
		SnapshotDir: *snapDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = render.WriteJSON(os.Stdout, plan)
		return 0
	}
	render.WritePlan(os.Stdout, plan, *noColor)
	return 0
}

func cmdSnapshot(args []string, st store.Store) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "error: snapshot requires a subcommand: save, list, or restore")
		return 2
	}
	switch args[0] {
	case "save":
		fs := flag.NewFlagSet("snapshot save", flag.ContinueOnError)
		snapDir := fs.String("snapshot-dir", "", "snapshot directory")
		reason := fs.String("reason", "manual", "snapshot reason label")
		if err := fs.Parse(hoistFlags(args[1:], map[string]bool{"snapshot-dir": true, "reason": true})); err != nil {
			return 2
		}
		path, _, err := snapshot.Save(st, *snapDir, *reason)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Snapshot saved: %s\n", path)
		return 0

	case "list":
		fs := flag.NewFlagSet("snapshot list", flag.ContinueOnError)
		snapDir := fs.String("snapshot-dir", "", "snapshot directory")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(args[1:], map[string]bool{"snapshot-dir": true})); err != nil {
			return 2
		}
		dir := *snapDir
		if dir == "" {
			dir = snapshot.DefaultDir(st)
		}
		items, err := snapshot.List(dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			_ = render.WriteJSON(os.Stdout, items)
			return 0
		}
		render.WriteSnapshots(os.Stdout, dir, items)
		return 0

	case "restore":
		fs := flag.NewFlagSet("snapshot restore", flag.ContinueOnError)
		dryRun := fs.Bool("dry-run", false, "preview changes without modifying registry (default when --yes is omitted)")
		yes := fs.Bool("yes", false, "restore User (HKCU) PATH from snapshot after saving a safety backup")
		snapDir := fs.String("snapshot-dir", "", "directory for automatic pre-restore backup")
		asJSON := fs.Bool("json", false, "output JSON")
		noColor := fs.Bool("no-color", false, "disable ANSI colors")
		if err := fs.Parse(hoistFlags(args[1:], map[string]bool{"snapshot-dir": true})); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "error: snapshot restore requires a snapshot file path")
			return 2
		}
		plan, err := ops.Restore(st, fs.Arg(0), ops.ModifyOptions{
			Apply:       *yes && !*dryRun,
			SnapshotDir: *snapDir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			_ = render.WriteJSON(os.Stdout, plan)
			return 0
		}
		render.WritePlan(os.Stdout, plan, *noColor)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "error: unknown snapshot subcommand %q (expected save, list, or restore)\n", args[0])
		return 2
	}
}
