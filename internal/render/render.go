package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Kut1nashi/pathdoctor/internal/diagnose"
	"github.com/Kut1nashi/pathdoctor/internal/ops"
	"github.com/Kut1nashi/pathdoctor/internal/snapshot"
	"github.com/Kut1nashi/pathdoctor/internal/which"
)

const (
	ansiReset  = "\033[0m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiGreen  = "\033[32m"
	ansiCyan   = "\033[36m"
	ansiDim    = "\033[90m"
	ansiBold   = "\033[1m"
)

func colorize(noColor bool, code, text string) string {
	if noColor {
		return text
	}
	return code + text + ansiReset
}

func severityLabel(noColor bool, sev diagnose.Severity) string {
	switch sev {
	case diagnose.SeverityCritical:
		return colorize(noColor, ansiRed+ansiBold, "CRITICAL")
	case diagnose.SeverityWarn:
		return colorize(noColor, ansiYellow+ansiBold, "WARN    ")
	default:
		return colorize(noColor, ansiCyan, "INFO    ")
	}
}

// WriteJSON writes v as indented JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteDoctor renders a full diagnostic report as human-readable text.
func WriteDoctor(w io.Writer, r diagnose.Report, noColor bool) {
	fmt.Fprintf(w, "%s\n", colorize(noColor, ansiBold, "pathdoctor — Windows PATH Health Report"))
	fmt.Fprintf(w, "%s\n\n", strings.Repeat("=", 54))

	fmt.Fprintf(w, "%s\n", colorize(noColor, ansiBold, "Layers:"))
	for _, l := range r.Layers {
		regType := string(l.RegType)
		if regType == "" {
			regType = "-"
		}
		lenFlag := ""
		if l.Layer != "Process" {
			if l.CharLength > diagnose.LongLimit {
				lenFlag = " " + colorize(noColor, ansiRed, "[>2048 TRUNCATION RISK]")
			} else if l.CharLength > diagnose.SetxLimit {
				lenFlag = " " + colorize(noColor, ansiYellow, "[>1024 setx RISK]")
			}
		}
		fmt.Fprintf(w, "  %-8s  type=%-13s  entries=%-3d  chars=%d%s\n",
			l.Layer, regType, l.EntryCount, l.CharLength, lenFlag)
	}
	fmt.Fprintln(w)

	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "%s No issues found. Your PATH looks clean.\n", colorize(noColor, ansiGreen+ansiBold, "OK"))
		return
	}

	fmt.Fprintf(w, "%s (%d critical, %d warn, %d info)\n",
		colorize(noColor, ansiBold, "Findings:"),
		r.Summary.Critical, r.Summary.Warn, r.Summary.Info)
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 54))

	for _, f := range r.Findings {
		fmt.Fprintf(w, "  [%s] %-16s (%s) %s\n",
			severityLabel(noColor, f.Severity),
			f.Code,
			f.Layer,
			f.Message,
		)
		if len(f.Shadow) > 0 {
			for _, m := range f.Shadow {
				status := fmt.Sprintf("#%d SHADOWED", m.Rank)
				if m.Active {
					status = colorize(noColor, ansiGreen, "#1 ACTIVE  ")
				}
				stubTag := ""
				if m.IsStub {
					stubTag = " " + colorize(noColor, ansiRed+ansiBold, "[STUB: "+m.StubReason+"]")
				}
				fmt.Fprintf(w, "       %s [%-12s] %s (%d bytes)%s\n",
					status, m.Layer, m.Path, m.Size, stubTag)
			}
		}
		if f.Suggestion != "" {
			fmt.Fprintf(w, "       %s %s\n", colorize(noColor, ansiDim, "->"), f.Suggestion)
		}
	}
}

// WriteDoctorMarkdown renders the diagnostic report as Markdown.
func WriteDoctorMarkdown(w io.Writer, r diagnose.Report) {
	fmt.Fprintln(w, "# pathdoctor Report")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Layers")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Layer | Registry Type | Entries | Chars |")
	fmt.Fprintln(w, "|-------|--------------|---------|-------|")
	for _, l := range r.Layers {
		regType := string(l.RegType)
		if regType == "" {
			regType = "-"
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d |\n", l.Layer, regType, l.EntryCount, l.CharLength)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "## Summary\n\n- Critical: %d\n- Warn: %d\n- Info: %d\n- Total: %d\n\n",
		r.Summary.Critical, r.Summary.Warn, r.Summary.Info, r.Summary.Total)

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No issues found.")
		return
	}

	fmt.Fprintln(w, "## Findings")
	fmt.Fprintln(w)
	for _, f := range r.Findings {
		fmt.Fprintf(w, "- **[%s] `%s` (%s)**: %s\n", f.Severity, f.Code, f.Layer, f.Message)
		if len(f.Shadow) > 0 {
			for _, m := range f.Shadow {
				state := fmt.Sprintf("#%d SHADOWED", m.Rank)
				if m.Active {
					state = "#1 ACTIVE"
				}
				stub := ""
				if m.IsStub {
					stub = fmt.Sprintf(" **[STUB: %s]**", m.StubReason)
				}
				fmt.Fprintf(w, "  - `%s` [%s] `%s` (%d bytes)%s\n", state, m.Layer, m.Path, m.Size, stub)
			}
		}
		if f.Suggestion != "" {
			fmt.Fprintf(w, "  - Suggestion: %s\n", f.Suggestion)
		}
	}
}

// WriteWhich renders super-which results for one or more commands.
func WriteWhich(w io.Writer, results []which.Result, noColor bool) {
	for i, res := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s %s\n", colorize(noColor, ansiBold, "Command:"), res.Command)
		if len(res.Matches) == 0 {
			fmt.Fprintf(w, "  %s not found in PATH\n", colorize(noColor, ansiYellow, "[MISS]"))
			continue
		}
		for _, m := range res.Matches {
			badge := fmt.Sprintf("#%d SHADOWED", m.Rank)
			if m.Active {
				badge = colorize(noColor, ansiGreen+ansiBold, "#1 ACTIVE  ")
			} else {
				badge = colorize(noColor, ansiDim, badge)
			}
			stub := ""
			if m.IsStub {
				stub = " " + colorize(noColor, ansiRed+ansiBold, "[STUB: "+m.StubReason+"]")
			}
			fmt.Fprintf(w, "  %s [%-12s] %s (%d bytes)%s\n",
				badge, m.Layer, m.Path, m.Size, stub)
		}
	}
}

// WritePlan renders a clean/add/remove/restore plan or execution result.
func WritePlan(w io.Writer, p ops.Plan, noColor bool) {
	mode := "DRY-RUN (no registry changes made)"
	if p.Applied {
		mode = colorize(noColor, ansiGreen+ansiBold, "APPLIED (WM_SETTINGCHANGE broadcast sent)")
	} else if !p.DryRun && !p.HasActionableChanges() {
		mode = "NO-OP (nothing to change)"
	}

	fmt.Fprintf(w, "%s %s — %s\n", colorize(noColor, ansiBold, "Operation:"), p.Operation, mode)
	fmt.Fprintf(w, "  User PATH type : %s -> %s\n", p.BeforeType, p.AfterType)
	fmt.Fprintf(w, "  Entries        : %d -> %d\n", p.BeforeCount, p.AfterCount)
	fmt.Fprintf(w, "  Char length    : %d -> %d\n", p.BeforeLen, p.AfterLen)
	if p.AfterLen > diagnose.SetxLimit {
		fmt.Fprintf(w, "  %s Resulting User PATH is %d chars (>1024; never modify it with setx.exe)\n",
			colorize(noColor, ansiYellow, "[WARN]"), p.AfterLen)
	}
	if p.SnapshotPath != "" {
		fmt.Fprintf(w, "  Snapshot saved : %s\n", p.SnapshotPath)
	}
	fmt.Fprintln(w)

	shown := 0
	for _, c := range p.Changes {
		if c.Action == "keep" && p.Operation == "clean" {
			continue
		}
		shown++
		tag := strings.ToUpper(c.Action)
		switch c.Action {
		case "remove":
			tag = colorize(noColor, ansiRed, "REMOVE   ")
		case "normalize":
			tag = colorize(noColor, ansiYellow, "NORMALIZE")
		case "add":
			tag = colorize(noColor, ansiGreen, "ADD      ")
		case "restore":
			tag = colorize(noColor, ansiCyan, "RESTORE  ")
		default:
			tag = colorize(noColor, ansiDim, "KEEP     ")
		}
		if c.Action == "normalize" {
			fmt.Fprintf(w, "  [%s] %q -> %q (%s)\n", tag, c.Raw, c.Result, c.Reason)
		} else if c.Action == "restore" {
			fmt.Fprintf(w, "  [%s] %s\n", tag, c.Reason)
		} else {
			fmt.Fprintf(w, "  [%s] %q (%s)\n", tag, c.Raw, c.Reason)
		}
	}
	if shown == 0 && p.Operation == "clean" {
		fmt.Fprintf(w, "  %s User PATH is already clean.\n", colorize(noColor, ansiGreen, "OK"))
	}
	if p.DryRun && p.HasActionableChanges() {
		fmt.Fprintf(w, "\nRe-run with %s to apply (a snapshot will be saved automatically before writing HKCU).\n",
			colorize(noColor, ansiBold, "--yes"))
	}
}

// WriteSnapshots renders a list of snapshot files.
func WriteSnapshots(w io.Writer, dir string, items []snapshot.EntryInfo) {
	fmt.Fprintf(w, "Snapshot directory: %s\n", dir)
	if len(items) == 0 {
		fmt.Fprintln(w, "No snapshots found.")
		return
	}
	for _, item := range items {
		fmt.Fprintf(w, "  %s  created=%s  user_type=%-13s  user_len=%-4d  reason=%s\n",
			item.Name,
			item.CreatedAt.Format("2006-01-02 15:04:05Z"),
			item.UserType,
			item.UserLen,
			item.Reason,
		)
	}
}
