package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"codeberg.org/happyduck/shelly/internal/inject"
)

// matchesDisplay renders completion candidates as basenames wrapped to width.
func matchesDisplay(matches []string, width int) string {
	const cap = 60
	var names []string
	for i, m := range matches {
		if i >= cap {
			names = append(names, fmt.Sprintf("…(+%d)", len(matches)-cap))
			break
		}
		n := filepath.Base(strings.TrimSuffix(m, "/"))
		if strings.HasSuffix(m, "/") {
			n += "/"
		}
		names = append(names, n)
	}
	var lines []string
	cur := ""
	for _, n := range names {
		switch {
		case cur == "":
			cur = n
		case len(cur)+1+len(n) <= width:
			cur += " " + n
		default:
			lines = append(lines, cur)
			cur = n
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	if len(lines) > 6 {
		lines = append(lines[:6], "…")
	}
	return strings.Join(lines, "\n")
}

// injectView renders the modal injection overlay for the current phase.
func (m model) injectView() string {
	in := m.inject
	inner := max(m.w-4, 44)
	t := inject.Techniques[in.techIdx]
	title := tabActiveStyle.Render(" inject ") + "  " +
		labelStyle.Render(fmt.Sprintf("PID %d ", in.pid)) + dimStyle.Render(in.pname)
	lines := []string{title, ""}

	switch in.phase {
	case injTechnique:
		lines = append(lines, listHeaderStyle.Render("choose a technique"), "")
		for i, te := range inject.Techniques {
			tag := "ptrace"
			if te.PtraceFree() {
				tag = "no-ptrace"
			}
			cell := padTrunc(te.Name(), 16)
			if i == in.techIdx {
				lines = append(lines, labelStyle.Render("➤ ")+selectedRowStyle.Render(cell)+" "+dimStyle.Render("["+tag+"]"))
			} else {
				lines = append(lines, "  "+valStyle.Render(cell)+" "+dimStyle.Render("["+tag+"]"))
			}
		}
		lines = append(lines, "", dimStyle.Render(truncate(t.Desc(), inner)), "",
			dimStyle.Render("↑/↓ choose · enter next · esc cancel"))
	case injPayload:
		lines = append(lines, listHeaderStyle.Render("choose a payload")+"  "+dimStyle.Render(t.Name()), "")
		for i, lab := range payloadChoiceLabels() {
			cell := padTrunc(lab, 16)
			if i == in.payIdx {
				lines = append(lines, labelStyle.Render("➤ ")+selectedRowStyle.Render(cell))
			} else {
				lines = append(lines, "  "+valStyle.Render(cell))
			}
		}
		lines = append(lines, "", dimStyle.Render(truncate(payloadDescAt(in.payIdx), inner)), "",
			dimStyle.Render("↑/↓ choose · enter next · esc back"))
	case injArg:
		req := "optional"
		if in.argRequiredNow() {
			req = "required"
		}
		hint := "enter next · esc back"
		if in.argPathMode() {
			hint = "tab complete · enter next · esc back"
		}
		lines = append(lines,
			listHeaderStyle.Render(in.headerLine()), "",
			labelStyle.Render(in.argHintNow())+" "+dimStyle.Render("("+req+")"), "",
			valStyle.Render(truncate(in.arg, inner-1))+"▏")
		if len(in.argMatches) > 0 {
			lines = append(lines, "", dimStyle.Render(matchesDisplay(in.argMatches, inner)))
		}
		lines = append(lines, "", dimStyle.Render(hint))
	case injConfirm:
		lines = append(lines, listHeaderStyle.Render("confirm"), "",
			valStyle.Render("technique : ")+labelStyle.Render(t.Name()))
		if t.UsesPayload() {
			lines = append(lines, valStyle.Render("payload   : ")+valStyle.Render(in.composedArg()))
		} else if strings.TrimSpace(in.arg) != "" {
			lines = append(lines, valStyle.Render("argument  : ")+valStyle.Render(in.arg))
		}
		lines = append(lines, valStyle.Render(fmt.Sprintf("target    : PID %d (%s)", in.pid, in.pname)), "",
			permWStyle.Render("⚠ this modifies a live process."))
		switch {
		case t.PtraceFree():
			lines = append(lines, dimStyle.Render("overwrites code in place — one-way, no restore."))
		case t.Name() == "dlopen":
			lines = append(lines, dimStyle.Render("the .so stays loaded after detach (persistent agent)."))
		}
		lines = append(lines, "",
			labelStyle.Render("y")+dimStyle.Render(" inject    ")+labelStyle.Render("n/esc")+dimStyle.Render(" cancel"))
	case injRunning:
		lines = append(lines, valStyle.Render("injecting…"))
	case injResult:
		head, st := "✓ done", permXStyle
		if !in.ok {
			head, st = "✗ failed", permWStyle
		}
		lines = append(lines, st.Render(head), "")
		for _, ln := range strings.Split(in.result, "\n") {
			lines = append(lines, valStyle.Render(truncate(ln, inner)))
		}
		lines = append(lines, "", dimStyle.Render("press any key to close"))
	}
	return detailBoxStyle.Width(inner).Render(strings.Join(lines, "\n"))
}
