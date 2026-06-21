package tui

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
)

// agentReplyMsg carries a resident agent's (formatted) response back to the
// detail tab for the given pid.
type agentReplyMsg struct {
	pid   int
	lines []string
}

// agentSendCmd runs one agent command in the background and returns its
// formatted reply as an agentReplyMsg (keeps the blocking socket IO off the
// event loop).
func agentSendCmd(pid int, cmdline string) tea.Cmd {
	return func() tea.Msg {
		reply, err := agent.AgentRoundtrip(strconv.Itoa(pid), cmdline)
		if err != nil {
			return agentReplyMsg{pid: pid, lines: []string{"error: " + err.Error()}}
		}
		return agentReplyMsg{pid: pid, lines: formatAgentReply(cmdline, reply)}
	}
}

// formatAgentReply turns a raw "ok …"/"err …" reply into display lines, decoding
// peek hex into a hex dump and call results into "returned …".
func formatAgentReply(cmdline, reply string) []string {
	verb, _, _ := strings.Cut(cmdline, " ")
	status, payload, _ := strings.Cut(reply, " ")
	if status != "ok" {
		return []string{"error: " + payload}
	}
	switch verb {
	case "peek":
		f := strings.Fields(cmdline)
		addrArg := ""
		if len(f) >= 2 {
			addrArg = f[1]
		}
		return strings.Split(agent.FormatPeek(addrArg, payload), "\n")
	case "call":
		dec, hexv, _ := strings.Cut(payload, " ")
		return []string{"returned " + dec + " (" + hexv + ")"}
	default: // ping / list / help / etc — payload may be multi-line
		var lines []string
		for _, l := range strings.Split(payload, "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			return []string{"ok"}
		}
		return lines
	}
}

func (d detailModel) updateConsole(msg tea.Msg) (detailModel, tea.Cmd) {
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return d, nil
	}
	switch key.String() {
	case "esc":
		d.console = false
	case "enter":
		cmd := strings.TrimSpace(d.consoleInput)
		d.consoleInput = ""
		switch {
		case cmd == "":
		case cmd == "cls": // client-side: clear the scrollback
			d.consoleLog = nil
		default:
			d.consoleLog = append(d.consoleLog, "> "+cmd)
			return d, agentSendCmd(d.proc.Pid, cmd)
		}
	case "backspace":
		if d.consoleInput != "" {
			d.consoleInput = d.consoleInput[:len(d.consoleInput)-1]
		}
	default:
		if key.Text != "" {
			d.consoleInput += key.Text
		}
	}
	return d, nil
}
