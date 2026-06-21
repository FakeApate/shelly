package tui

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/procfs"
)

func (l listModel) view(w, contentH int) string {
	tableWidth := max(w-2, 24)
	capsW := capsWidth(tableWidth)
	vis := l.visibleRows(contentH)

	lines := make([]string, 0, vis+1)
	lines = append(lines, listHeaderStyle.Render(rowText("PID", "STATE", "THR", "NAME", "NS", "M", "R", "NOTABLE CAPS", capsW)))
	for i := l.top; i < l.top+vis; i++ {
		if i >= len(l.visible) {
			lines = append(lines, rowText("", "", "", "", "", "", "", "", capsW))
			continue
		}
		idx := l.visible[i]
		st := l.procs[idx]
		// Build the row in segments so the colored M and R cells don't break the
		// full-width selection bar.
		left := strings.Join([]string{
			padTrunc(strconv.Itoa(st.Pid), wPID),
			padTrunc(st.State.String(), wState),
			padTrunc(strconv.Itoa(st.Threads), wThr),
			padTrunc(st.Name, wName),
			padTrunc(procfs.NamespaceMarker(st, l.host), wNS),
		}, " ") + " "
		m := procfs.MapsSymbol(l.mstat[idx])
		r := procfs.ReachSymbol(l.reach[idx])
		right := " " + padTrunc(procfs.FormatNotableCaps(st.CapEff), capsW)
		if i == l.cursor {
			lines = append(lines, selectedRowStyle.Render(left+m+" "+r+right))
		} else {
			lines = append(lines,
				rowStyle.Render(left)+
					mapsCellStyle(l.mstat[idx], l.mrwx[idx]).Render(m)+
					rowStyle.Render(" ")+
					reachCellStyle(l.reach[idx]).Render(r)+
					rowStyle.Render(right))
		}
	}
	return tableBoxStyle.Render(strings.Join(lines, "\n"))
}

// mapsCellStyle colors the M cell: pink for a process with a notable (non-JIT)
// rwx region, mint for a normal userspace process, dim otherwise.
func mapsCellStyle(s procfs.MapsStatus, rwx bool) lipgloss.Style {
	switch {
	case s == procfs.MapsPresent && rwx:
		return lipgloss.NewStyle().Foreground(cHotPink).Bold(true)
	case s == procfs.MapsPresent:
		return lipgloss.NewStyle().Foreground(cMint)
	default:
		return dimStyle
	}
}

// reachCellStyle colors the R cell: mint when the caller can attach (uid/gid
// match or CAP_SYS_PTRACE), dim otherwise.
func reachCellStyle(ok bool) lipgloss.Style {
	if ok {
		return lipgloss.NewStyle().Foreground(cMint)
	}
	return dimStyle
}

// capsWidth flexes the last column so a row exactly fills tableWidth.
func capsWidth(tableWidth int) int {
	return max(tableWidth-wFixed-(numCols-1), 12)
}

func rowText(pid, state, thr, name, ns, mp, reach, caps string, capsW int) string {
	return strings.Join([]string{
		padTrunc(pid, wPID),
		padTrunc(state, wState),
		padTrunc(thr, wThr),
		padTrunc(name, wName),
		padTrunc(ns, wNS),
		padTrunc(mp, wMap),
		padTrunc(reach, wReach),
		padTrunc(caps, capsW),
	}, " ")
}
