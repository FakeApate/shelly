package tui

import (
	"fmt"
	"strconv"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/procfs"
)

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
