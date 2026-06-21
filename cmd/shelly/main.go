package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"

	"codeberg.org/happyduck/shelly/internal/agent"
	"codeberg.org/happyduck/shelly/internal/inject"
	"codeberg.org/happyduck/shelly/internal/procfs"
	"codeberg.org/happyduck/shelly/internal/tui"
)

func main() {
	// Subcommands (ptrace instrumentation of own processes) take priority.
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		inject.ProbeCmd(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "mmaptest" {
		inject.MmapTestCmd(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "inject" {
		inject.InjectCmd(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		agent.AgentCmd(os.Args[2:])
		return
	}

	// On a real terminal launch the TUI; when piped or redirected, fall back
	// to the plain table so the tool stays scriptable.
	if isInteractive() {
		if err := tui.RunTUI(); err != nil {
			fmt.Fprintln(os.Stderr, "shelly:", err)
			os.Exit(1)
		}
		return
	}

	procs, err := procfs.CollectProcs()
	if err != nil {
		fmt.Fprintln(os.Stderr, "shelly:", err)
		os.Exit(1)
	}
	uid, gid, canPtrace := procfs.CallerCreds()
	printTable(os.Stdout, procs, procfs.HostUserNS(), uid, gid, canPtrace)
}

// isInteractive reports whether stdout is a terminal.
func isInteractive() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// printTable writes the owned-process overview as an aligned text table.
func printTable(w io.Writer, procs []*procfs.ProcStatus, host string, uid, gid uint32, canPtrace bool) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tSTATE\tTHR\tNAME\tNS\tM\tR\tNOTABLE CAPS")
	for _, st := range procs {
		status, _ := procfs.ProbeMaps(strconv.Itoa(st.Pid))
		fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
			st.Pid, st.State, st.Threads, st.Name,
			procfs.NamespaceMarker(st, host), procfs.MapsSymbol(status),
			procfs.ReachSymbol(procfs.Reachable(st, uid, gid, canPtrace)), procfs.FormatNotableCaps(st.CapEff))
	}
	tw.Flush()
}
