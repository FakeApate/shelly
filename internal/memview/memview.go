package memview

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// ReadMem reads n bytes of process pid's memory starting at addr, page by page
// so a single unreadable page (a hole or PROT_NONE guard) doesn't abort the
// whole window. Returns the bytes plus a parallel validity slice (false where a
// byte could not be read). Read-only: it only opens /proc/<pid>/mem for reading.
func ReadMem(pid string, addr uint64, n int) (data []byte, valid []bool) {
	data = make([]byte, n)
	valid = make([]bool, n)
	if n <= 0 {
		return
	}
	f, err := os.Open("/proc/" + pid + "/mem")
	if err != nil {
		return
	}
	defer f.Close()

	const pg = 4096
	for off := 0; off < n; {
		cur := addr + uint64(off)
		chunk := int((cur/pg+1)*pg - cur) // up to the next page boundary
		if chunk > n-off {
			chunk = n - off
		}
		m, _ := f.ReadAt(data[off:off+chunk], int64(cur))
		for i := 0; i < m; i++ {
			valid[off+i] = true
		}
		off += chunk
	}
	return
}

// HexDump renders up to rows lines of 16 bytes: "ADDRESS  hex…  |ascii|".
// Unreadable bytes show as "??" and "." in the ASCII gutter.
func HexDump(addr uint64, data []byte, valid []bool, rows int) string {
	var b strings.Builder
	for r := 0; r < rows && r*16 < len(data); r++ {
		base := r * 16
		fmt.Fprintf(&b, "%012x  ", addr+uint64(base))
		var ascii strings.Builder
		for c := 0; c < 16; c++ {
			i := base + c
			switch {
			case i >= len(data):
				b.WriteString("   ")
				ascii.WriteByte(' ')
			case valid[i]:
				fmt.Fprintf(&b, "%02x ", data[i])
				if ch := data[i]; ch >= 0x20 && ch < 0x7f {
					ascii.WriteByte(ch)
				} else {
					ascii.WriteByte('.')
				}
			default:
				b.WriteString("?? ")
				ascii.WriteByte('.')
			}
			if c == 7 {
				b.WriteByte(' ') // gap between the two 8-byte halves
			}
		}
		b.WriteString(" |")
		b.WriteString(ascii.String())
		b.WriteString("|\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// DisasmView decodes up to rows x86-64 instructions from addr, rendering
// "ADDRESS  bytes  mnemonic operands" (Intel syntax). It also returns the byte
// length of the first instruction, for instruction-granular down-scrolling.
// Unreadable or undecodable bytes render as "??"/"(bad)" and advance one byte.
func DisasmView(addr uint64, data []byte, valid []bool, rows int) (text string, firstLen int) {
	var b strings.Builder
	off := 0
	for line := 0; line < rows && off < len(data); line++ {
		at := addr + uint64(off)
		end := off
		for end < len(data) && valid[end] {
			end++
		}
		switch {
		case end == off: // current byte unreadable
			fmt.Fprintf(&b, "%012x  ??\n", at)
			off++
		default:
			inst, err := x86asm.Decode(data[off:end], 64)
			if err != nil || inst.Len == 0 {
				fmt.Fprintf(&b, "%012x  %-14s (bad)\n", at, fmt.Sprintf("%02x", data[off]))
				off++
				continue
			}
			fmt.Fprintf(&b, "%012x  %-14s %s\n", at, hexBytes(data[off:off+inst.Len]),
				x86asm.IntelSyntax(inst, at, nil))
			if line == 0 {
				firstLen = inst.Len
			}
			off += inst.Len
		}
	}
	if firstLen == 0 {
		firstLen = 1
	}
	return strings.TrimRight(b.String(), "\n"), firstLen
}

// hexBytes renders instruction bytes compactly, capped so the column stays narrow.
func hexBytes(b []byte) string {
	if len(b) > 7 {
		return fmt.Sprintf("%x…", b[:7])
	}
	return fmt.Sprintf("%x", b)
}

// ClipLines truncates every line of s to w display runes (no wrapping).
func ClipLines(s string, w int) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = truncate(lines[i], w)
	}
	return strings.Join(lines, "\n")
}

// SubClamp returns a-sub, clamped to a floor of lo (no unsigned underflow).
func SubClamp(a, sub, lo uint64) uint64 {
	if a < lo+sub {
		return lo
	}
	return a - sub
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
