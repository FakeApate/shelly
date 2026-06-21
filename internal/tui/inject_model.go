package tui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
	"codeberg.org/happyduck/shelly/internal/inject"
	"codeberg.org/happyduck/shelly/internal/procfs"
)

// injectState drives the modal injection flow: pick a technique, enter its
// argument, confirm, run (shelling out to `shelly inject`), show the result.
type injectState struct {
	phase      injPhase
	pid        int
	pname      string
	proc       *procfs.ProcStatus // the target (for opening its tab on success)
	techIdx    int                // index into inject.Techniques
	payIdx     int                // index into payload choices (len(inject.Payloads) == custom file)
	arg        string             // editable argument buffer (payload text or method arg)
	argMatches []string           // last Tab-completion candidates (file-path args)
	result     string             // output shown in injResult
	ok         bool               // result success
}

type injPhase int

const (
	injTechnique injPhase = iota
	injPayload
	injArg
	injConfirm
	injRunning
	injResult
)

// payloadChoiceLabels lists the picker entries: the built-in inject.Payloads plus a
// trailing "custom" (load your own .bin). Index len(inject.Payloads) is custom.
func payloadChoiceLabels() []string {
	labs := make([]string, 0, len(inject.Payloads)+1)
	for _, p := range inject.Payloads {
		labs = append(labs, p.Name())
	}
	return append(labs, "custom")
}

func payloadDescAt(i int) string {
	if i < len(inject.Payloads) {
		return inject.Payloads[i].Desc()
	}
	return "load your own raw .bin shellcode (must end in int3)"
}

func (in *injectState) customPayloadSelected() bool { return in.payIdx == len(inject.Payloads) }

// headerLine names the technique, and the chosen payload for run-style methods.
func (in *injectState) headerLine() string {
	t := inject.Techniques[in.techIdx]
	if t.UsesPayload() {
		return t.Name() + " · " + payloadChoiceLabels()[in.payIdx]
	}
	return t.Name()
}

// argHintNow / argRequiredNow describe the argument expected in the injArg phase,
// which is the payload's text (or a file path) for run-style methods, else the
// method's own argument.
func (in *injectState) argHintNow() string {
	t := inject.Techniques[in.techIdx]
	switch {
	case !t.UsesPayload():
		return t.ArgHint()
	case in.customPayloadSelected():
		return "path to .bin shellcode"
	default:
		return inject.Payloads[in.payIdx].ArgHint()
	}
}

func (in *injectState) argRequiredNow() bool {
	t := inject.Techniques[in.techIdx]
	if !t.UsesPayload() {
		return t.ArgRequired()
	}
	return in.customPayloadSelected() // a custom file needs a path
}

// argPathMode reports whether the injArg argument is a filesystem path (the
// dlopen .so or a custom payload .bin) — i.e. Tab completion applies.
func (in *injectState) argPathMode() bool {
	t := inject.Techniques[in.techIdx]
	if t.UsesPayload() {
		return in.customPayloadSelected()
	}
	return t.ArgIsFile()
}

// completePath does shell-style completion of a path fragment: it returns the
// fragment extended to the longest common prefix of matching directory entries,
// plus the matches (directories carry a trailing "/"). A leading ~ expands to
// $HOME.
func completePath(frag string) (completed string, matches []string) {
	expanded := frag
	if frag == "~" || strings.HasPrefix(frag, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			expanded = home + strings.TrimPrefix(frag, "~")
		}
	}
	dir, base := filepath.Split(expanded)
	searchDir := dir
	if searchDir == "" {
		searchDir = "."
	}
	ents, err := os.ReadDir(searchDir)
	if err != nil {
		return frag, nil
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, base) {
			continue
		}
		full := dir + name
		if e.IsDir() {
			full += "/"
		}
		matches = append(matches, full)
	}
	if len(matches) == 0 {
		return frag, nil
	}
	lcp := matches[0]
	for _, m := range matches[1:] {
		for !strings.HasPrefix(m, lcp) {
			lcp = lcp[:len(lcp)-1]
		}
	}
	return lcp, matches
}

// composedArg builds the positional argument passed to `shelly inject`: the
// method arg for non-payload methods, a file path for custom payloads, or
// "name[:text]" for built-in payloads.
func (in *injectState) composedArg() string {
	t := inject.Techniques[in.techIdx]
	switch {
	case !t.UsesPayload(), in.customPayloadSelected():
		return in.arg
	case strings.TrimSpace(in.arg) == "":
		return inject.Payloads[in.payIdx].Name()
	default:
		return inject.Payloads[in.payIdx].Name() + ":" + in.arg
	}
}

// injectDoneMsg carries the result of the `shelly inject` subprocess.
type injectDoneMsg struct {
	output    string
	err       error
	agentLive bool // a resident agent socket came up after a successful inject
}

// runInjectCmd shells out to this same binary's `inject` subcommand so the
// ptrace/​/proc-mem work runs in a clean child process, not on the Bubble Tea
// event loop, and reuses the exact verified CLI path.
func runInjectCmd(method string, pid int, arg string) tea.Cmd {
	return func() tea.Msg {
		exe, err := os.Executable()
		if err != nil {
			return injectDoneMsg{err: err}
		}
		args := []string{"inject", "--method=" + method, strconv.Itoa(pid)}
		if strings.TrimSpace(arg) != "" {
			args = append(args, arg)
		}
		out, err := exec.Command(exe, args...).CombinedOutput()
		msg := injectDoneMsg{output: strings.TrimSpace(string(out)), err: err}
		if err == nil { // an agent's socket may take a moment to bind after load
			for i := 0; i < 12 && !agent.HasAgent(strconv.Itoa(pid)); i++ {
				time.Sleep(50 * time.Millisecond)
			}
			msg.agentLive = agent.HasAgent(strconv.Itoa(pid))
		}
		return msg
	}
}

// injectTarget returns the process the inject overlay should act on (the list
// selection, or the active detail tab's process) and whether the caller can
// reach it credential-wise.
func (m model) injectTarget() (*procfs.ProcStatus, bool) {
	if m.active == 0 {
		p := m.list.selected()
		if p == nil {
			return nil, false
		}
		return p, m.list.reach[m.list.visible[m.list.cursor]]
	}
	d := m.details[m.active-1]
	uid, gid, canP := procfs.CallerCreds()
	return d.proc, procfs.Reachable(d.proc, uid, gid, canP)
}

// updateInject drives the modal injection flow. ctrl+c always quits; esc backs
// out one step (or cancels); other keys are phase-specific.
func (m model) updateInject(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	in := m.inject
	key := msg.String()
	if key == "ctrl+c" {
		return m, tea.Quit
	}
	switch in.phase {
	case injTechnique:
		switch key {
		case "esc":
			m.inject = nil
		case "up", "k":
			in.techIdx = (in.techIdx - 1 + len(inject.Techniques)) % len(inject.Techniques)
		case "down", "j":
			in.techIdx = (in.techIdx + 1) % len(inject.Techniques)
		case "enter":
			t := inject.Techniques[in.techIdx]
			switch {
			case t.UsesPayload():
				in.payIdx = 0
				in.phase = injPayload
			case t.ArgHint() != "":
				in.arg, in.argMatches = "", nil
				in.phase = injArg
			default:
				in.phase = injConfirm
			}
		}
	case injPayload:
		n := len(inject.Payloads) + 1
		switch key {
		case "esc":
			in.phase = injTechnique
		case "up", "k":
			in.payIdx = (in.payIdx - 1 + n) % n
		case "down", "j":
			in.payIdx = (in.payIdx + 1) % n
		case "enter":
			in.arg, in.argMatches = "", nil
			in.phase = injArg
		}
	case injArg:
		switch key {
		case "esc":
			if inject.Techniques[in.techIdx].UsesPayload() {
				in.phase = injPayload
			} else {
				in.phase = injTechnique
			}
		case "backspace":
			if in.arg != "" {
				in.arg = in.arg[:len(in.arg)-1]
			}
			in.argMatches = nil
		case "tab":
			if in.argPathMode() {
				in.arg, in.argMatches = completePath(in.arg)
			}
		case "enter":
			if !(in.argRequiredNow() && strings.TrimSpace(in.arg) == "") {
				in.phase = injConfirm
			}
		default:
			if msg.Text != "" {
				in.arg += msg.Text
				in.argMatches = nil
			}
		}
	case injConfirm:
		switch key {
		case "y", "Y":
			in.phase = injRunning
			return m, runInjectCmd(inject.Techniques[in.techIdx].Name(), in.pid, in.composedArg())
		case "n", "N", "esc":
			in.phase = injTechnique
		}
	case injRunning:
		// ignore keys while the subprocess runs
	case injResult:
		m.inject = nil // any key closes
	}
	return m, nil
}
