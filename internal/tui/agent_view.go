package tui

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
)

func (d detailModel) consoleBody(w, contentH int) string {
	inner := max(w-4, 24)
	rows := max(contentH-4, 3) // border + header + input + hint
	pid := strconv.Itoa(d.proc.Pid)

	dot := permWStyle.Render("●offline")
	if agent.HasAgent(pid) {
		dot = permXStyle.Render("●online")
	}
	hdr := labelStyle.Render("agent console ") + dot + dimStyle.Render("  "+agent.AgentSocket(pid))

	log := d.consoleLog
	if len(log) > rows {
		log = log[len(log)-rows:]
	}
	body := make([]string, 0, rows)
	for _, l := range log {
		body = append(body, valStyle.Render(truncate(l, inner)))
	}
	for len(body) < rows {
		body = append(body, "")
	}
	input := labelStyle.Render("> ") + valStyle.Render(truncate(d.consoleInput, inner-2)) + "▏"
	hint := dimStyle.Render("enter send · esc back   ·   ping · peek <a> <n> · call <sym> [args] · list · help · cls")
	content := lipgloss.JoinVertical(lipgloss.Left, hdr, strings.Join(body, "\n"), input, hint)
	return detailBoxStyle.Width(inner).Render(content)
}
