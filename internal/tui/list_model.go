package tui

import (
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/procfs"
)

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
