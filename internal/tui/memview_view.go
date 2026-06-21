package tui

import (
	"fmt"
	"strconv"

	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/memview"
)

func (d detailModel) memViewBody(w, contentH int) string {
	inner := max(w-4, 24)
	rows := d.memRows(contentH)
	pid := strconv.Itoa(d.proc.Pid)

	mode := "hex"
	if d.memDisasm {
		mode = "disasm"
	}
	hdr := labelStyle.Render(d.memRegion.Perms.String()+" ") +
		valStyle.Render(fmt.Sprintf("%012x", d.memAddr)) +
		dimStyle.Render(fmt.Sprintf("  %s  ·  esc back · d hex/disasm", mode))

	data, valid := memview.ReadMem(pid, d.memAddr, (rows+1)*16)
	var dump string
	if d.memDisasm {
		dump, _ = memview.DisasmView(d.memAddr, data, valid, rows)
	} else {
		dump = memview.HexDump(d.memAddr, data, valid, rows)
	}
	body := lipgloss.JoinVertical(lipgloss.Left, hdr, memview.ClipLines(dump, inner))
	return detailBoxStyle.Width(inner).Render(body)
}
