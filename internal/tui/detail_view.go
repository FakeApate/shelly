package tui

import (
	"fmt"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/procfs"
)

func (d detailModel) view(w, contentH int) string {
	if d.console {
		return d.consoleBody(w, contentH)
	}
	if d.memView {
		return d.memViewBody(w, contentH)
	}
	st := d.proc
	inner := max(w-4, 24) // border (2) + padding (2)

	status := lipgloss.JoinVertical(lipgloss.Left,
		field("State", st.State.String())+"   "+field("Threads", strconv.Itoa(st.Threads))+"   "+field("TracerPid", strconv.Itoa(st.TracerPid)),
		field("Uid", quad(st.Uid))+"   "+field("Gid", quad(st.Gid)),
		field("Seccomp", seccompStr(st.Seccomp))+"   "+field("NoNewPrivs", yesno(st.NoNewPrivs))+"   "+field("NS", procfs.NamespaceMarker(st, d.host)),
		field("CapEff", truncate(procfs.FormatNotableCaps(st.CapEff), inner-8)),
	)
	body := lipgloss.JoinVertical(lipgloss.Left, status, "", d.mapsTable(inner, contentH))
	return detailBoxStyle.Width(inner).Render(body)
}

func (d detailModel) mapsTable(inner, contentH int) string {
	if d.mapsErr != nil {
		return labelStyle.Render("maps ") + dimStyle.Render("unreadable: "+d.mapsErr.Error())
	}
	var w, x, rwx int
	for _, mp := range d.maps {
		if mp.Writable() {
			w++
		}
		if mp.Executable() {
			x++
		}
		if mp.Writable() && mp.Executable() {
			rwx++
		}
	}

	filtered := d.filtered()
	win := d.mapsWindow(contentH)
	end := min(d.offset+win, len(filtered))

	const wAddr, wPerms, wSize = 25, 4, 8
	wPath := max(inner-wAddr-wPerms-wSize-3, 6)

	header := mapHeaderStyle.Render(strings.Join([]string{
		padTrunc("ADDRESS", wAddr), padTrunc("PERMS", wPerms), padLeft("SIZE", wSize), padTrunc("PATH", wPath),
	}, " "))

	rows := make([]string, 0, win)
	for i := d.offset; i < end; i++ {
		rows = append(rows, renderMapRow(filtered[i], wPath, i == d.mapCursor))
	}

	summary := labelStyle.Render("maps ") +
		dimStyle.Render(fmt.Sprintf("%d regions · %dw %dx %drwx · filter: %s   [%d-%d/%d]",
			len(d.maps), w, x, rwx, d.filter, min(d.offset+1, len(filtered)), end, len(filtered)))
	return lipgloss.JoinVertical(lipgloss.Left, summary, header, strings.Join(rows, "\n"))
}

func renderMapRow(mp procfs.Mapping, wPath int, selected bool) string {
	addr := fmt.Sprintf("%012x-%012x", mp.Start, mp.End)
	perms := padTrunc(mp.Perms.String(), 4)
	size := padLeft(humanSize(mp.Size()), 8)
	rwx := mp.Writable() && mp.Executable()
	jit := rwx && mp.LikelyJIT()
	path := mp.Path
	if path == "" {
		path = "[anon]"
	}
	if jit {
		path += " jit?" // managed JIT cache — racy, not a clean target
	}
	path = padTrunc(path, wPath)

	if selected {
		// Full-width selection bar: plain text so the background paints cleanly.
		return selectedRowStyle.Render(strings.Join([]string{addr, perms, size, path}, " "))
	}

	ps, pst := dimStyle, pathStyle
	switch {
	case jit:
		pst = dimStyle // JIT rwx recedes; perms already dim
	case rwx:
		ps = permRWXStyle // notable rwx: the standout target
	case mp.Writable():
		ps = permWStyle
	case mp.Executable():
		ps = permXStyle
	}
	return strings.Join([]string{
		addrStyle.Render(addr),
		ps.Render(perms),
		dimStyle.Render(size),
		pst.Render(path),
	}, " ")
}
