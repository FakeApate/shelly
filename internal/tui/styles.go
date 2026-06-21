package tui

import (
	"time"

	"charm.land/lipgloss/v2"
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
