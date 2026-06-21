package tui

import (
	"fmt"
	"strconv"
	"strings"
)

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
