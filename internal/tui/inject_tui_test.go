package tui

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
	"codeberg.org/happyduck/shelly/internal/inject"
	"codeberg.org/happyduck/shelly/internal/procfs"
)

func TestAgentConsoleRoundtrip(t *testing.T) {
	pid := 999123
	sock := agent.AgentSocket(strconv.Itoa(pid))
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer os.Remove(sock)
	go func() { // a stub agent: read a request, reply "ok pong", close
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Read(make([]byte, 256))
			c.Write([]byte("ok pong\n"))
			c.Close()
		}
	}()

	m := listWith(true)
	m.details = []detailModel{newDetail(&procfs.ProcStatus{Pid: pid, Name: "fake"}, "")}
	m.active = 1

	m, _ = feed(t, m, keyRune('a')) // open console (socket exists -> hasAgent)
	if !m.details[0].console {
		t.Fatalf("'a' did not open the agent console")
	}
	for _, r := range "ping" {
		m, _ = feed(t, m, keyRune(r))
	}
	m, cmd := feed(t, m, keyCode(tea.KeyEnter))
	if cmd == nil {
		t.Fatalf("enter produced no send command")
	}
	if m.details[0].consoleInput != "" {
		t.Fatalf("input not cleared after send")
	}
	m, _ = feed(t, m, cmd()) // run the send cmd, feed its reply back
	got := strings.Join(m.details[0].consoleLog, "\n")
	if !strings.Contains(got, "> ping") || !strings.Contains(got, "pong") {
		t.Fatalf("console log = %q, want '> ping' and 'pong'", got)
	}

	// esc closes the console (does not close the tab).
	m, _ = feed(t, m, keyCode(tea.KeyEscape))
	if m.details[0].console || len(m.details) != 1 {
		t.Fatalf("esc should close the console but keep the tab")
	}
}

func TestConsoleCls(t *testing.T) {
	d := newDetail(&procfs.ProcStatus{Pid: 12345, Name: "x"}, "")
	d.console = true
	d.consoleLog = []string{"> ping", "pong"}
	d.consoleInput = "cls"
	d, cmd := d.updateConsole(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd != nil {
		t.Fatalf("cls should be client-side, not sent to the agent")
	}
	if len(d.consoleLog) != 0 {
		t.Fatalf("cls did not clear the scrollback: %v", d.consoleLog)
	}
}

func TestCompletePath(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"agent.so", "agentx.so"} {
		os.WriteFile(dir+"/"+n, nil, 0o644)
	}
	os.Mkdir(dir+"/sub", 0o755)

	// Ambiguous prefix → longest common prefix, both matches.
	if c, ms := completePath(dir + "/age"); c != dir+"/agent" || len(ms) != 2 {
		t.Fatalf("ambiguous: c=%q ms=%v", c, ms)
	}
	// Unique prefix → full filename.
	if c, ms := completePath(dir + "/agentx"); c != dir+"/agentx.so" || len(ms) != 1 {
		t.Fatalf("unique: c=%q ms=%v", c, ms)
	}
	// Directory completion gets a trailing slash.
	if c, _ := completePath(dir + "/su"); c != dir+"/sub/" {
		t.Fatalf("dir: c=%q", c)
	}
}

func TestInjectTabCompletes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/agent.so", nil, 0o644)

	m := listWith(true)
	m, _ = feed(t, m, keyRune('i'))
	for inject.Techniques[m.inject.techIdx].Name() != "dlopen" {
		m, _ = feed(t, m, keyCode(tea.KeyDown))
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter)) // -> injArg (dlopen is a file arg)
	if m.inject.phase != injArg || !m.inject.argPathMode() {
		t.Fatalf("expected a path-mode injArg, got phase=%v path=%v", phaseName(m.inject), m.inject.argPathMode())
	}
	m.inject.arg = dir + "/age"
	m, _ = feed(t, m, keyCode(tea.KeyTab))
	if m.inject.arg != dir+"/agent.so" {
		t.Fatalf("Tab did not complete: arg=%q", m.inject.arg)
	}
}

func keyRune(r rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: r, Text: string(r)} }
func keyCode(c rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: c} }

func feed(t *testing.T, m model, msg tea.Msg) (model, tea.Cmd) {
	t.Helper()
	mm, cmd := m.Update(msg)
	return mm.(model), cmd
}

func listWith(reach bool) model {
	v := &procfs.ProcStatus{Pid: 4242, Name: "victim", Uid: [4]uint32{0, 0, 0, 0}}
	l := listModel{
		procs: []*procfs.ProcStatus{v}, mstat: []procfs.MapsStatus{procfs.MapsPresent},
		mrwx: []bool{false}, reach: []bool{reach}, all: true, lastClickRow: -1,
	}
	l.recomputeVisible()
	return model{list: l, w: 100, h: 30}
}

func TestInjectOverlayFlow(t *testing.T) {
	m := listWith(true)

	// 'i' opens the technique picker on the reachable selection.
	m, _ = feed(t, m, keyRune('i'))
	if m.inject == nil || m.inject.phase != injTechnique {
		t.Fatalf("after 'i': inject=%v phase=%v, want injTechnique", m.inject != nil, phaseName(m.inject))
	}
	if m.inject.pid != 4242 {
		t.Fatalf("inject pid = %d, want 4242", m.inject.pid)
	}
	_ = m.View() // must not panic while rendering the overlay

	// Down to procmem-hijack (index 3), then enter -> arg phase.
	for i := 0; i < 3; i++ {
		m, _ = feed(t, m, keyCode(tea.KeyDown))
	}
	if got := inject.Techniques[m.inject.techIdx].Name(); got != "procmem-hijack" {
		t.Fatalf("selected technique = %q, want procmem-hijack", got)
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injArg {
		t.Fatalf("phase after enter = %v, want injArg", phaseName(m.inject))
	}

	// A required arg must be supplied before confirm.
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injArg {
		t.Fatalf("empty required arg advanced past injArg")
	}
	for _, r := range "note" {
		m, _ = feed(t, m, keyRune(r))
	}
	if m.inject.arg != "note" {
		t.Fatalf("arg buffer = %q, want note", m.inject.arg)
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injConfirm {
		t.Fatalf("phase = %v, want injConfirm", phaseName(m.inject))
	}

	// Confirm fires the injection command and enters the running phase.
	m, cmd := feed(t, m, keyRune('y'))
	if m.inject.phase != injRunning || cmd == nil {
		t.Fatalf("confirm: phase=%v cmd=%v, want injRunning + non-nil cmd", phaseName(m.inject), cmd != nil)
	}

	// The subprocess result lands as injResult.
	m, _ = feed(t, m, injectDoneMsg{output: "procmem-hijack: patched note", err: nil})
	if m.inject.phase != injResult || !m.inject.ok {
		t.Fatalf("after done: phase=%v ok=%v, want injResult ok", phaseName(m.inject), m.inject.ok)
	}

	// Any key closes the overlay.
	m, _ = feed(t, m, keyRune(' '))
	if m.inject != nil {
		t.Fatalf("overlay did not close on keypress")
	}
}

func TestInjectUnreachableBlocked(t *testing.T) {
	m := listWith(false)
	m, _ = feed(t, m, keyRune('i'))
	if m.inject == nil || m.inject.phase != injResult || m.inject.ok {
		t.Fatalf("unreachable 'i' should open a failed result, got phase=%v", phaseName(m.inject))
	}
}

func TestInjectEscCancels(t *testing.T) {
	m := listWith(true)
	m, _ = feed(t, m, keyRune('i'))
	m, _ = feed(t, m, keyCode(tea.KeyEscape))
	if m.inject != nil {
		t.Fatalf("esc should cancel the overlay")
	}
}

func phaseName(in *injectState) string {
	if in == nil {
		return "<nil>"
	}
	return []string{"technique", "payload", "arg", "confirm", "running", "result"}[in.phase]
}

func TestInjectPayloadPickerFlow(t *testing.T) {
	m := listWith(true)
	m, _ = feed(t, m, keyRune('i')) // technique picker

	// Navigate to mmap-stub (a payload technique).
	for inject.Techniques[m.inject.techIdx].Name() != "mmap-stub" {
		m, _ = feed(t, m, keyCode(tea.KeyDown))
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter)) // -> payload picker
	if m.inject.phase != injPayload {
		t.Fatalf("phase = %v, want injPayload", phaseName(m.inject))
	}

	// Pick the stdout payload (index 0), enter -> arg.
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injArg {
		t.Fatalf("phase = %v, want injArg", phaseName(m.inject))
	}
	// stdout's text is optional: empty enter advances.
	for _, r := range "hi there" {
		m, _ = feed(t, m, keyRune(r))
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injConfirm {
		t.Fatalf("phase = %v, want injConfirm", phaseName(m.inject))
	}
	if got := m.inject.composedArg(); got != "stdout:hi there" {
		t.Fatalf("composedArg = %q, want stdout:hi there", got)
	}
}

func TestInjectCustomPayloadRequiresPath(t *testing.T) {
	m := listWith(true)
	m, _ = feed(t, m, keyRune('i'))
	for inject.Techniques[m.inject.techIdx].Name() != "code-cave" {
		m, _ = feed(t, m, keyCode(tea.KeyDown))
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter)) // payload picker
	// Move to the trailing "custom" entry.
	m.inject.payIdx = len(inject.Payloads)
	m, _ = feed(t, m, keyCode(tea.KeyEnter)) // -> arg (custom path)
	if !m.inject.argRequiredNow() {
		t.Fatalf("custom payload arg should be required")
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter)) // empty -> must stay
	if m.inject.phase != injArg {
		t.Fatalf("empty custom path advanced past injArg")
	}
	for _, r := range "/tmp/x.bin" {
		m, _ = feed(t, m, keyRune(r))
	}
	m, _ = feed(t, m, keyCode(tea.KeyEnter))
	if m.inject.phase != injConfirm || m.inject.composedArg() != "/tmp/x.bin" {
		t.Fatalf("custom path flow: phase=%v arg=%q", phaseName(m.inject), m.inject.composedArg())
	}
}
