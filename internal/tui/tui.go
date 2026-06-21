package tui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
	"codeberg.org/happyduck/shelly/internal/inject"
	"codeberg.org/happyduck/shelly/internal/memview"
	"codeberg.org/happyduck/shelly/internal/procfs"
)

// doubleClickInterval is the window in which a second click on the same row
// counts as a double-click (terminals don't report double-clicks natively).
const doubleClickInterval = 400 * time.Millisecond

// Bubblegum palette.
var (
	cHotPink   = lipgloss.Color("#FF2E97")
	cPink      = lipgloss.Color("#FF6AC1")
	cLightPink = lipgloss.Color("#FFC2E2")
	cMint      = lipgloss.Color("#5BF0B0")
	cCream     = lipgloss.Color("#FFF1F8")
	cDim       = lipgloss.Color("#C58AB0")

	tabActiveStyle   = lipgloss.NewStyle().Bold(true).Foreground(cCream).Background(cHotPink)
	tabInactiveStyle = lipgloss.NewStyle().Foreground(cDim)
	tabBarStyle      = lipgloss.NewStyle().Foreground(cDim)
	footerStyle      = lipgloss.NewStyle().Foreground(cDim)
	tableBoxStyle    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cPink)
	detailBoxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cPink).Padding(0, 1)
	listHeaderStyle  = lipgloss.NewStyle().Bold(true).Foreground(cHotPink)
	mapHeaderStyle   = lipgloss.NewStyle().Bold(true).Foreground(cPink)
	rowStyle         = lipgloss.NewStyle().Foreground(cCream)
	selectedRowStyle = lipgloss.NewStyle().Foreground(cCream).Background(cHotPink).Bold(true)
	labelStyle       = lipgloss.NewStyle().Foreground(cHotPink).Bold(true)
	valStyle         = lipgloss.NewStyle().Foreground(cCream)
	dimStyle         = lipgloss.NewStyle().Foreground(cDim)
	addrStyle        = lipgloss.NewStyle().Foreground(cLightPink)
	pathStyle        = lipgloss.NewStyle().Foreground(cCream)
	permWStyle       = lipgloss.NewStyle().Foreground(cHotPink).Bold(true) // writable
	permXStyle       = lipgloss.NewStyle().Foreground(cMint)               // executable
	permRWXStyle     = lipgloss.NewStyle().Foreground(cCream).Background(cHotPink).Bold(true)
)

// List columns; NOTABLE CAPS flexes. Columns are joined by a single space, so a
// row is Σ(width) + (numCols-1) wide.
const (
	wPID    = 7
	wState  = 10
	wThr    = 4
	wName   = 18
	wNS     = 14
	wMap    = 1 // maps indicator
	wReach  = 1 // reach (caller can attach) indicator
	numCols = 8
	wFixed  = wPID + wState + wThr + wName + wNS + wMap + wReach

	// Screen rows above the first data row: tab bar (0), box top border (1),
	// column header (2) → data starts at 3.
	listDataStartY = 3
)

// permFilter restricts the maps table to regions matching certain permissions.
type permFilter int

const (
	filterAll permFilter = iota
	filterWritable
	filterExecutable
	filterRWX
	numPermFilters
)

func (f permFilter) String() string {
	switch f {
	case filterWritable:
		return "writable"
	case filterExecutable:
		return "executable"
	case filterRWX:
		return "rwx"
	default:
		return "all"
	}
}

func (f permFilter) match(mp procfs.Mapping) bool {
	switch f {
	case filterWritable:
		return mp.Writable()
	case filterExecutable:
		return mp.Executable()
	case filterRWX:
		return mp.Writable() && mp.Executable()
	default:
		return true
	}
}

// openDetailMsg asks the root model to open (or focus) a detail tab.
type openDetailMsg struct{ proc *procfs.ProcStatus }

func openCmd(p *procfs.ProcStatus) tea.Cmd {
	return func() tea.Msg { return openDetailMsg{p} }
}

// model is the root: a permanent process-list tab plus zero or more detail tabs.
type model struct {
	list    listModel
	details []detailModel
	active  int // 0 = list, else details[active-1]
	help    bool
	inject  *injectState // non-nil while the injection overlay is open
	w, h    int
}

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

func RunTUI() error {
	procs, err := procfs.CollectProcs()
	if err != nil {
		return err
	}
	yama, _ := procfs.ReadYamaScope()
	_, err = tea.NewProgram(newModel(procs, procfs.HostUserNS(), yama)).Run()
	return err
}

func newModel(procs []*procfs.ProcStatus, host string, yama procfs.YamaScope) model {
	uid, gid, canPtrace := procfs.CallerCreds()
	mstat := make([]procfs.MapsStatus, len(procs))
	mrwx := make([]bool, len(procs))
	reach := make([]bool, len(procs))
	for i, p := range procs {
		mstat[i], mrwx[i] = procfs.ProbeMaps(strconv.Itoa(p.Pid))
		reach[i] = procfs.Reachable(p, uid, gid, canPtrace)
	}
	l := listModel{procs: procs, mstat: mstat, mrwx: mrwx, reach: reach,
		host: host, yama: yama, uid: int(uid), lastClickRow: -1}
	l.recomputeVisible()
	return model{list: l, w: 80, h: 24}
}

func (m model) Init() tea.Cmd { return nil }

func (m model) contentHeight() int { return max(m.h-2, 1) } // tab bar + footer

func (m *model) openTab(p *procfs.ProcStatus) {
	for i, d := range m.details {
		if d.proc.Pid == p.Pid {
			m.active = i + 1 // already open: focus it
			return
		}
	}
	m.details = append(m.details, newDetail(p, m.list.host))
	m.active = len(m.details)
}

func (m *model) closeActive() {
	if m.active == 0 {
		return // the list tab is permanent
	}
	i := m.active - 1
	m.details = append(m.details[:i], m.details[i+1:]...)
	m.active = min(m.active, len(m.details))
}

func (m *model) nextTab() { m.active = (m.active + 1) % (len(m.details) + 1) }
func (m *model) prevTab() {
	n := len(m.details) + 1
	m.active = (m.active - 1 + n) % n
}

func (m *model) routeToActive(msg tea.Msg) (tea.Model, tea.Cmd) {
	ch := m.contentHeight()
	var cmd tea.Cmd
	if m.active == 0 {
		m.list, cmd = m.list.update(msg, ch)
	} else if m.active-1 < len(m.details) {
		m.details[m.active-1], cmd = m.details[m.active-1].update(msg, ch)
	}
	return *m, cmd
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

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.list.reconcile(m.list.visibleRows(m.contentHeight()))
		return m, nil

	case openDetailMsg:
		m.openTab(msg.proc)
		return m, nil

	case agentReplyMsg:
		for i := range m.details {
			if m.details[i].proc.Pid == msg.pid {
				m.details[i].consoleLog = append(m.details[i].consoleLog, msg.lines...)
			}
		}
		return m, nil

	case injectDoneMsg:
		if m.inject != nil {
			// If the inject brought up a live agent, jump straight into its console.
			if msg.err == nil && msg.agentLive && m.inject.proc != nil {
				p := m.inject.proc
				m.inject = nil
				m.openTab(p)
				d := &m.details[m.active-1]
				d.console = true
				d.consoleLog = []string{"agent online — type 'help'"}
				return m, nil
			}
			m.inject.phase = injResult
			m.inject.ok = msg.err == nil
			m.inject.result = msg.output
			if msg.err != nil && m.inject.result == "" {
				m.inject.result = msg.err.Error()
			}
		}
		return m, nil

	case tea.KeyPressMsg:
		key := msg.String()
		if m.inject != nil { // modal injection flow owns all keys
			return m.updateInject(msg)
		}
		if m.help { // any key dismisses help (q still quits)
			if key == "q" || key == "ctrl+c" {
				return m, tea.Quit
			}
			m.help = false
			return m, nil
		}
		// While typing a filter in the list, keys go to the editor (ctrl+c quits).
		if m.active == 0 && m.list.filtering {
			if key == "ctrl+c" {
				return m, tea.Quit
			}
			return m.routeToActive(msg)
		}
		// While the agent console is open, keys go to it (ctrl+c quits).
		if m.active > 0 && m.details[m.active-1].console {
			if key == "ctrl+c" {
				return m, tea.Quit
			}
			return m.routeToActive(msg)
		}
		switch key {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "f1", "h", "?":
			m.help = true
			return m, nil
		case "i": // inject into the selected/active process
			if p, ok := m.injectTarget(); p != nil {
				st := &injectState{pid: p.Pid, pname: p.Name, proc: p}
				if ok {
					st.phase = injTechnique
				} else {
					st.phase = injResult
					st.result = fmt.Sprintf("PID %d (%s) is not reachable (R=✗) — you can't attach or patch it.", p.Pid, p.Name)
				}
				m.inject = st
			}
			return m, nil
		case "tab":
			m.nextTab()
			return m, nil
		case "shift+tab":
			m.prevTab()
			return m, nil
		case "x", "ctrl+w":
			m.closeActive()
			return m, nil
		case "esc":
			if m.active == 0 && m.list.filter != "" { // clear an applied filter
				m.list.filter = ""
				m.list.recomputeVisible()
				return m, nil
			}
			if m.active > 0 && m.details[m.active-1].memView { // leave memory view
				m.details[m.active-1].memView = false
				return m, nil
			}
			m.closeActive() // close the active detail tab (no-op on the list)
			return m, nil
		}
		return m.routeToActive(msg)

	case tea.MouseClickMsg:
		if m.inject != nil {
			return m, nil
		}
		if m.help {
			m.help = false
			return m, nil
		}
		if msg.Button == tea.MouseLeft && msg.Y == 0 { // tab bar
			if t := m.tabAtX(msg.X); t >= 0 {
				m.active = t
			}
			return m, nil
		}
		return m.routeToActive(msg)

	case tea.MouseWheelMsg:
		if m.help || m.inject != nil {
			return m, nil
		}
		return m.routeToActive(msg)
	}
	return m, nil
}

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

// ---- list tab ----

type listModel struct {
	procs     []*procfs.ProcStatus // all processes, sorted by PID
	mstat     []procfs.MapsStatus  // parallel: maps presence
	mrwx      []bool               // parallel: notable (non-JIT) rwx region
	reach     []bool               // parallel: caller can attach (credential-level)
	host      string
	yama      procfs.YamaScope
	uid       int
	all       bool   // show all processes (true) or only the caller's (false, default)
	rwxOnly   bool   // show only processes with an rwx region
	filter    string // free-text filter (matches name / pid / notable caps)
	filtering bool   // currently editing the filter

	visible      []int // indices into procs currently shown
	cursor, top  int   // into visible
	lastClick    time.Time
	lastClickRow int
}

// recomputeVisible rebuilds the shown index set for the current `all` toggle and
// clamps the cursor/top into range.
func (l *listModel) recomputeVisible() {
	l.visible = l.visible[:0]
	q := strings.ToLower(l.filter)
	for i, st := range l.procs {
		if !l.all && int(st.Uid[0]) != l.uid {
			continue
		}
		if l.rwxOnly && !l.mrwx[i] {
			continue
		}
		if q != "" && !procMatches(st, q) {
			continue
		}
		l.visible = append(l.visible, i)
	}
	if l.cursor >= len(l.visible) {
		l.cursor = max(len(l.visible)-1, 0)
	}
	if l.top > l.cursor {
		l.top = l.cursor
	}
}

// procMatches reports whether st matches the (lowercased) query against its
// name, PID, or notable-caps text.
func procMatches(st *procfs.ProcStatus, q string) bool {
	if strings.Contains(strings.ToLower(st.Name), q) {
		return true
	}
	if strings.Contains(strconv.Itoa(st.Pid), q) {
		return true
	}
	return strings.Contains(strings.ToLower(procfs.FormatNotableCaps(st.CapEff)), q)
}

func (l listModel) visibleRows(contentH int) int { return max(contentH-3, 1) } // box borders + column header

func (l *listModel) reconcile(vis int) {
	if l.cursor < l.top {
		l.top = l.cursor
	}
	if l.cursor >= l.top+vis {
		l.top = l.cursor - vis + 1
	}
	l.top = min(max(l.top, 0), max(len(l.visible)-vis, 0))
}

func (l *listModel) moveCursor(d, vis int) {
	if len(l.visible) == 0 {
		return
	}
	l.cursor = min(max(l.cursor+d, 0), len(l.visible)-1)
	l.reconcile(vis)
}

func (l *listModel) scroll(d, vis int) {
	l.top = min(max(l.top+d, 0), max(len(l.visible)-vis, 0))
}

func (l listModel) rowAtY(y, vis int) int {
	if y < listDataStartY || y >= listDataStartY+vis {
		return -1
	}
	if idx := l.top + (y - listDataStartY); idx >= 0 && idx < len(l.visible) {
		return idx
	}
	return -1
}

func (l listModel) selected() *procfs.ProcStatus {
	if l.cursor >= 0 && l.cursor < len(l.visible) {
		return l.procs[l.visible[l.cursor]]
	}
	return nil
}

// click selects the row at y, returning the process to open on a double-click.
func (l *listModel) click(y, vis int) *procfs.ProcStatus {
	row := l.rowAtY(y, vis)
	if row < 0 {
		return nil
	}
	l.cursor = row
	now := time.Now()
	if row == l.lastClickRow && now.Sub(l.lastClick) < doubleClickInterval {
		l.lastClickRow = -1
		return l.procs[l.visible[row]]
	}
	l.lastClickRow = row
	l.lastClick = now
	return nil
}

func (l listModel) update(msg tea.Msg, contentH int) (listModel, tea.Cmd) {
	vis := l.visibleRows(contentH)
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		if l.filtering {
			switch msg.String() {
			case "esc":
				l.filter = ""
				l.filtering = false
				l.recomputeVisible()
				l.reconcile(vis)
			case "enter":
				l.filtering = false // apply, keep text
			case "backspace":
				if r := []rune(l.filter); len(r) > 0 {
					l.filter = string(r[:len(r)-1])
					l.recomputeVisible()
					l.reconcile(vis)
				}
			default:
				if msg.Text != "" { // printable char(s)
					l.filter += msg.Text
					l.recomputeVisible()
					l.reconcile(vis)
				}
			}
			return l, nil
		}
		switch msg.String() {
		case "up", "k":
			l.moveCursor(-1, vis)
		case "down", "j":
			l.moveCursor(1, vis)
		case "pgup", "b":
			l.moveCursor(-vis, vis)
		case "pgdown", "f":
			l.moveCursor(vis, vis)
		case "home", "g":
			l.cursor = 0
			l.reconcile(vis)
		case "end", "G":
			l.cursor = max(len(l.visible)-1, 0)
			l.reconcile(vis)
		case "/":
			l.filtering = true
		case "w":
			l.rwxOnly = !l.rwxOnly
			l.recomputeVisible()
			l.reconcile(vis)
		case "a":
			l.all = !l.all
			l.recomputeVisible()
			l.reconcile(vis)
		case "enter":
			if p := l.selected(); p != nil {
				return l, openCmd(p)
			}
		}
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			l.scroll(-3, vis)
		case tea.MouseWheelDown:
			l.scroll(3, vis)
		}
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft {
			if p := l.click(msg.Y, vis); p != nil {
				return l, openCmd(p)
			}
		}
	}
	return l, nil
}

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

// ---- detail tab ----

type detailModel struct {
	proc    *procfs.ProcStatus
	host    string
	maps    []procfs.Mapping
	mapsErr error
	offset  int // first visible map row (into filtered)
	filter  permFilter

	mapCursor       int // selected map row (into filtered)
	lastMapClick    time.Time
	lastMapClickRow int

	// memory view: read-only drill-in on the selected region.
	memView   bool
	memRegion procfs.Mapping
	memAddr   uint64 // top-of-view address within memRegion
	memDisasm bool   // disassembly vs hex

	// agent console: talk to a resident agent (if the process has one).
	console      bool
	consoleInput string
	consoleLog   []string
}

func newDetail(p *procfs.ProcStatus, host string) detailModel {
	d := detailModel{proc: p, host: host, lastMapClickRow: -1}
	d.maps, d.mapsErr = procfs.ReadMaps(strconv.Itoa(p.Pid))
	return d
}

func (d detailModel) title() string { return fmt.Sprintf("%s(%d)", d.proc.Name, d.proc.Pid) }

func (d detailModel) mapsWindow(contentH int) int { return max(contentH-9, 3) }

func (d detailModel) filtered() []procfs.Mapping {
	if d.filter == filterAll {
		return d.maps
	}
	out := make([]procfs.Mapping, 0, len(d.maps))
	for _, mp := range d.maps {
		if d.filter.match(mp) {
			out = append(out, mp)
		}
	}
	return out
}

func (d *detailModel) clamp(win int) {
	hi := max(len(d.filtered())-win, 0)
	if d.offset > hi {
		d.offset = hi
	}
	if d.offset < 0 {
		d.offset = 0
	}
}

// mapReconcile keeps the selected map row within the visible window.
func (d *detailModel) mapReconcile(win int) {
	n := len(d.filtered())
	if d.mapCursor >= n {
		d.mapCursor = max(n-1, 0)
	}
	if d.mapCursor < 0 {
		d.mapCursor = 0
	}
	if d.mapCursor < d.offset {
		d.offset = d.mapCursor
	}
	if d.mapCursor >= d.offset+win {
		d.offset = d.mapCursor - win + 1
	}
	d.offset = min(max(d.offset, 0), max(n-win, 0))
}

func (d *detailModel) moveMapCursor(delta, win int) {
	if len(d.filtered()) == 0 {
		return
	}
	d.mapCursor = min(max(d.mapCursor+delta, 0), len(d.filtered())-1)
	d.mapReconcile(win)
}

// mapRowAtY maps a screen y to a filtered-maps index, or -1. Map rows begin at a
// fixed screen row in the detail tab: tab bar(0) + box border(1) + 4 status
// lines + blank + summary + header = 9.
func (d detailModel) mapRowAtY(y, win int) int {
	const mapDataStartY = 9
	if y < mapDataStartY || y >= mapDataStartY+win {
		return -1
	}
	if idx := d.offset + (y - mapDataStartY); idx >= 0 && idx < len(d.filtered()) {
		return idx
	}
	return -1
}

// clickMap selects the map row at y. A second click on the same row within
// doubleClickInterval is detected and reserved for a future drill-in action.
// clickMap selects the map row at y and reports whether it was a double-click
// (same row within doubleClickInterval).
func (d *detailModel) clickMap(y, win int) (doubleClick bool) {
	row := d.mapRowAtY(y, win)
	if row < 0 {
		return false
	}
	d.mapCursor = row
	now := time.Now()
	if row == d.lastMapClickRow && now.Sub(d.lastMapClick) < doubleClickInterval {
		d.lastMapClickRow = -1
		return true
	}
	d.lastMapClickRow = row
	d.lastMapClick = now
	return false
}

func (d detailModel) update(msg tea.Msg, contentH int) (detailModel, tea.Cmd) {
	if d.console {
		return d.updateConsole(msg)
	}
	if d.memView {
		return d.updateMem(msg, contentH), nil
	}
	win := d.mapsWindow(contentH)
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "a":
			if agent.HasAgent(strconv.Itoa(d.proc.Pid)) {
				d.console = true
			}
		case "down", "j":
			d.moveMapCursor(1, win)
		case "up", "k":
			d.moveMapCursor(-1, win)
		case "pgdown", "f", " ":
			d.moveMapCursor(win, win)
		case "pgup", "b":
			d.moveMapCursor(-win, win)
		case "home", "g":
			d.mapCursor = 0
			d.mapReconcile(win)
		case "end", "G":
			d.mapCursor = max(len(d.filtered())-1, 0)
			d.mapReconcile(win)
		case "p":
			d.filter = (d.filter + 1) % numPermFilters
			d.mapCursor = 0
			d.offset = 0
		case "enter":
			d.openMem()
		}
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			d.offset = max(d.offset-3, 0)
		case tea.MouseWheelDown:
			d.offset += 3
			d.clamp(win)
		}
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft && d.clickMap(msg.Y, win) {
			d.openMem() // double-click drills into memory
		}
	}
	return d, nil
}

func (d detailModel) memRows(contentH int) int { return max(contentH-3, 3) } // border + header

// openMem enters the read-only memory view for the currently selected region.
func (d *detailModel) openMem() {
	maps := d.filtered()
	if d.mapCursor < 0 || d.mapCursor >= len(maps) {
		return
	}
	d.memRegion = maps[d.mapCursor]
	d.memAddr = d.memRegion.Start
	d.memDisasm = d.memRegion.Executable() // default to disasm for code
	d.memView = true
}

func (d detailModel) updateMem(msg tea.Msg, contentH int) detailModel {
	rows := d.memRows(contentH)
	pid := strconv.Itoa(d.proc.Pid)
	downStep := func() uint64 {
		if d.memDisasm {
			data, valid := memview.ReadMem(pid, d.memAddr, 16)
			_, fl := memview.DisasmView(d.memAddr, data, valid, 1)
			return uint64(fl)
		}
		return 16
	}
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "backspace", "left":
			d.memView = false
		case "d":
			d.memDisasm = !d.memDisasm
		case "down", "j":
			d.memAddr += downStep()
		case "up", "k":
			step := uint64(16)
			if d.memDisasm {
				step = 1
			}
			d.memAddr = memview.SubClamp(d.memAddr, step, d.memRegion.Start)
		case "pgdown", "f", " ":
			d.memAddr += uint64(rows) * 16
		case "pgup", "b":
			d.memAddr = memview.SubClamp(d.memAddr, uint64(rows)*16, d.memRegion.Start)
		case "home", "g":
			d.memAddr = d.memRegion.Start
		case "end", "G":
			d.memAddr = memview.SubClamp(d.memRegion.End, uint64(rows)*16, d.memRegion.Start)
		}
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			d.memAddr = memview.SubClamp(d.memAddr, 16, d.memRegion.Start)
		case tea.MouseWheelDown:
			d.memAddr += 16
		}
	}
	if d.memAddr < d.memRegion.Start {
		d.memAddr = d.memRegion.Start
	}
	if d.memRegion.End > d.memRegion.Start && d.memAddr >= d.memRegion.End {
		d.memAddr = d.memRegion.End - 1
	}
	return d
}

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

// ---- shared helpers ----

func field(label, val string) string {
	return labelStyle.Render(label+": ") + valStyle.Render(val)
}

func quad(q [4]uint32) string {
	return fmt.Sprintf("%d/%d/%d/%d", q[0], q[1], q[2], q[3])
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func seccompStr(n int) string {
	switch n {
	case 0:
		return "disabled"
	case 1:
		return "strict"
	case 2:
		return "filter"
	default:
		return strconv.Itoa(n)
	}
}

func humanSize(n uint64) string {
	const k = 1024
	switch {
	case n >= k*k*k*k:
		return fmt.Sprintf("%.1fT", float64(n)/(k*k*k*k))
	case n >= k*k*k:
		return fmt.Sprintf("%.1fG", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1fM", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%dK", n/k)
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// padTrunc fits s to exactly w display runes: truncating with an ellipsis if
// too long, padding with spaces if too short.
func padTrunc(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > w {
		if w == 1 {
			return "…"
		}
		return string(r[:w-1]) + "…"
	}
	return s + strings.Repeat(" ", w-len(r))
}

// padLeft right-aligns s within width w (no truncation).
func padLeft(s string, w int) string {
	if n := len([]rune(s)); n < w {
		return strings.Repeat(" ", w-n) + s
	}
	return s
}

// truncate shortens s to at most n display runes, adding an ellipsis.
func truncate(s string, n int) string {
	if n < 1 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}
