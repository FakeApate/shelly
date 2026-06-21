package tui

import (
	"fmt"
	"strconv"
	"time"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/agent"
	"codeberg.org/happyduck/shelly/internal/procfs"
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
