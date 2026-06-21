package tui

import (
	"strconv"

	tea "charm.land/bubbletea/v2"

	"codeberg.org/happyduck/shelly/internal/memview"
)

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
