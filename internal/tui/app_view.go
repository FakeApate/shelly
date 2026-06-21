package tui

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
)

func (m model) View() tea.View {
	ch := m.contentHeight()
	var content string
	switch {
	case m.inject != nil:
		content = m.injectView()
	case m.help:
		content = m.helpView()
	case m.active == 0:
		content = m.list.view(m.w, ch)
	default:
		content = m.details[m.active-1].view(m.w, ch)
	}
	body := lipgloss.JoinVertical(lipgloss.Left, m.renderTabBar(), content, m.renderFooter())

	v := tea.NewView(body)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	return v
}

func (m model) tabLabels() []string {
	labels := []string{"processes"}
	for _, d := range m.details {
		labels = append(labels, d.title())
	}
	return labels
}

func (m model) renderTabBar() string {
	var parts []string
	for i, lab := range m.tabLabels() {
		s := " " + lab + " "
		if i == m.active {
			parts = append(parts, tabActiveStyle.Render(s))
		} else {
			parts = append(parts, tabInactiveStyle.Render(s))
		}
	}
	return tabBarStyle.Width(m.w).Render(lipgloss.JoinHorizontal(lipgloss.Top, parts...))
}

// tabAtX maps an x coordinate on the tab bar to a tab index, or -1.
func (m model) tabAtX(x int) int {
	pos := 0
	for i, lab := range m.tabLabels() {
		w := len([]rune(lab)) + 2 // the " label " padding
		if x >= pos && x < pos+w {
			return i
		}
		pos += w
	}
	return -1
}

func (m model) renderFooter() string {
	if m.inject != nil {
		return footerStyle.Render(truncate("injection overlay — esc/n cancel · ctrl+c quit", max(m.w, 1)))
	}
	if m.help {
		return footerStyle.Render(truncate("press any key to close help", max(m.w, 1)))
	}
	if m.active == 0 && m.list.filtering {
		return footerStyle.Render(truncate("filter: "+m.list.filter+"▏    enter apply · esc clear", max(m.w, 1)))
	}
	var hints, active string
	if m.active == 0 {
		hints = "↑/↓ move · / filter · w rwx-only · a all/mine · enter open · i inject · f1 help · q quit"
		if m.list.rwxOnly {
			active += "rwx-only "
		}
		if m.list.filter != "" {
			active += "filter:" + m.list.filter + " "
		}
	} else if d := m.details[m.active-1]; d.console {
		hints = "agent console — enter send · esc back · ctrl+c quit"
	} else if d.memView {
		hints = "↑/↓ scroll · d hex/disasm · esc back · tab switch · q quit"
	} else {
		hints = "↑/↓ select map · enter view mem · p filter · i inject · tab switch · x close · f1 help · q quit"
		if agent.HasAgent(strconv.Itoa(d.proc.Pid)) {
			hints = "a agent · " + hints
		}
	}
	line := hints + "  ·  " + active + fmt.Sprintf("ptrace_scope: %s · uid %d", m.list.yama, m.list.uid)
	return footerStyle.Render(truncate(line, max(m.w, 1)))
}

// helpView renders the full-screen help overlay: column legend and key actions.
func (m model) helpView() string {
	inner := max(m.w-4, 40)
	hdr := func(s string) string { return listHeaderStyle.Render(s) }
	row := func(k, desc string) string { return labelStyle.Render(padTrunc(k, 16)) + dimStyle.Render(desc) }
	lines := []string{
		tabActiveStyle.Render(" shelly — process inspector ") + "  " + dimStyle.Render("browse read-only · i to inject"),
		"",
		hdr("Columns"),
		row("PID / THR", "process id · thread count"),
		row("STATE", "R run · S sleep · D disk · Z zombie · T stopped · I idle"),
		row("NAME", "executable (comm)"),
		row("NS", "- host · pidns · userns · userns? = ns/user readlink denied"),
		row("M", "maps: ✓ present (pink ✓ = notable rwx) · ○ none/kthread · ? unreadable"),
		row("R", "reach: ✓ can attach (uid+gid match or CAP_SYS_PTRACE) · ✗ no"),
		row("NOTABLE CAPS", "notable effective caps; (+N) = N more hidden"),
		"",
		hdr("Keys — process list"),
		row("↑/↓  j/k", "move    pgup/pgdn page    g/G top/bottom"),
		row("/", "free-text filter (name / pid / caps) · esc clears"),
		row("w", "only processes with a notable (non-JIT) rwx region"),
		row("(detail)", "rwx at 7f… anon = JIT (dim, 'jit?'); other rwx stands out"),
		row("a", "show all processes / only mine"),
		row("enter, 2×click", "open the process in a new tab"),
		row("i", "inject into the selected process (pick technique → confirm)"),
		row("tab, shift+tab", "switch tab    x / esc  close a detail tab"),
		"",
		hdr("Keys — detail tab"),
		row("↑/↓ j/k, click", "select a memory-map row   (wheel scrolls)"),
		row("enter, 2×click", "view the region's memory (hex / x86-64 disasm)"),
		row("p", "filter maps: all → writable → executable → rwx"),
		row("a", "agent console (if a resident agent is loaded) — ping / peek / call"),
		row("(mem view)", "↑/↓ scroll · d hex/disasm · esc back"),
		"",
		row("f1 / h / ?", "toggle this help    q  quit"),
	}
	return detailBoxStyle.Width(inner).Render(strings.Join(lines, "\n"))
}
