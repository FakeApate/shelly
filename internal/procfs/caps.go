package procfs

import (
	"fmt"
	"strings"
)

// Cap is a Linux capability, identified by its bit number within the
// capability bitmasks exposed in /proc/<pid>/status (CapInh, CapPrm, CapEff,
// CapBnd, CapAmb). See capabilities(7) and <linux/capability.h>.
type Cap uint

// Capability bit numbers, per <linux/capability.h>. CAP_SYS_PTRACE is the key
// one for ptrace-free injection: a process holding it in its effective set can
// use process_vm_writev(2) or write /proc/<pid>/mem against processes it does
// not own, bypassing the usual UID-match check.
const (
	CAP_CHOWN              Cap = 0
	CAP_DAC_OVERRIDE       Cap = 1
	CAP_DAC_READ_SEARCH    Cap = 2
	CAP_FOWNER             Cap = 3
	CAP_FSETID             Cap = 4
	CAP_KILL               Cap = 5
	CAP_SETGID             Cap = 6
	CAP_SETUID             Cap = 7
	CAP_SETPCAP            Cap = 8
	CAP_LINUX_IMMUTABLE    Cap = 9
	CAP_NET_BIND_SERVICE   Cap = 10
	CAP_NET_BROADCAST      Cap = 11
	CAP_NET_ADMIN          Cap = 12
	CAP_NET_RAW            Cap = 13
	CAP_IPC_LOCK           Cap = 14
	CAP_IPC_OWNER          Cap = 15
	CAP_SYS_MODULE         Cap = 16
	CAP_SYS_RAWIO          Cap = 17
	CAP_SYS_CHROOT         Cap = 18
	CAP_SYS_PTRACE         Cap = 19
	CAP_SYS_PACCT          Cap = 20
	CAP_SYS_ADMIN          Cap = 21
	CAP_SYS_BOOT           Cap = 22
	CAP_SYS_NICE           Cap = 23
	CAP_SYS_RESOURCE       Cap = 24
	CAP_SYS_TIME           Cap = 25
	CAP_SYS_TTY_CONFIG     Cap = 26
	CAP_MKNOD              Cap = 27
	CAP_LEASE              Cap = 28
	CAP_AUDIT_WRITE        Cap = 29
	CAP_AUDIT_CONTROL      Cap = 30
	CAP_SETFCAP            Cap = 31
	CAP_MAC_OVERRIDE       Cap = 32
	CAP_MAC_ADMIN          Cap = 33
	CAP_SYSLOG             Cap = 34
	CAP_WAKE_ALARM         Cap = 35
	CAP_BLOCK_SUSPEND      Cap = 36
	CAP_AUDIT_READ         Cap = 37
	CAP_PERFMON            Cap = 38
	CAP_BPF                Cap = 39
	CAP_CHECKPOINT_RESTORE Cap = 40
)

// capNames maps a capability bit number to its name; the index is the bit.
var capNames = [...]string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
	"CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
	"CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST",
	"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
	"CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE",
	"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
	"CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
	"CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
	"CAP_CHECKPOINT_RESTORE",
}

// String returns the capability's name (e.g. "CAP_SYS_PTRACE"). Bits not known
// to this build fall back to "CAP_<n>" so nothing is lost on newer kernels.
func (c Cap) String() string {
	if int(c) < len(capNames) {
		return capNames[c]
	}
	return fmt.Sprintf("CAP_%d", uint(c))
}

// Set reports whether capability c is present in the bitmask.
func (c Cap) Set(mask uint64) bool {
	return mask&(uint64(1)<<uint(c)) != 0
}

// DecodeCaps returns every capability set in mask, in ascending bit order.
// Bits beyond the known set are still returned (as CAP_<n>).
func DecodeCaps(mask uint64) []Cap {
	var caps []Cap
	for bit := uint(0); bit < 64; bit++ {
		if mask&(uint64(1)<<bit) != 0 {
			caps = append(caps, Cap(bit))
		}
	}
	return caps
}

// FormatCaps renders a capability mask as a space-separated list of names,
// or "(none)" when empty.
func FormatCaps(mask uint64) string {
	caps := DecodeCaps(mask)
	if len(caps) == 0 {
		return "(none)"
	}
	names := make([]string, len(caps))
	for i, c := range caps {
		names[i] = c.String()
	}
	return strings.Join(names, " ")
}

// notableCaps is the set worth surfacing when sizing up a process as an
// injection target: holding any of these means code running inside it can
// access memory, change credentials, override file permissions, or reach the
// kernel/hardware. Capabilities outside this set (timers, auditing, niceness,
// etc.) are treated as noise. Edit this map to change what counts as notable.
var notableCaps = map[Cap]bool{
	// memory / process control — the direct injection lever
	CAP_SYS_PTRACE: true,
	// credential change — become another user / hand out caps
	CAP_SETUID:  true,
	CAP_SETGID:  true,
	CAP_SETPCAP: true,
	CAP_SETFCAP: true,
	// file access override — read or write anything on disk
	CAP_DAC_OVERRIDE:    true,
	CAP_DAC_READ_SEARCH: true,
	CAP_FOWNER:          true,
	CAP_CHOWN:           true,
	// kernel / hardware — full-system compromise
	CAP_SYS_ADMIN:  true,
	CAP_SYS_MODULE: true,
	CAP_SYS_RAWIO:  true,
	CAP_BPF:        true,
	CAP_PERFMON:    true,
	CAP_MKNOD:      true,
	// mandatory access control / boot
	CAP_MAC_ADMIN:    true,
	CAP_MAC_OVERRIDE: true,
	CAP_SYS_BOOT:     true,
}

// Notable reports whether c is in the notable set (see notableCaps).
func (c Cap) Notable() bool { return notableCaps[c] }

// ShortName returns the capability name without the "CAP_" prefix (e.g.
// "SYS_PTRACE"), for compact display.
func (c Cap) ShortName() string { return strings.TrimPrefix(c.String(), "CAP_") }

// FormatNotableCaps renders only the notable capabilities present in mask, by
// short name, and summarizes any remaining (non-notable) capabilities as
// "(+N)". It returns "(none)" for an empty mask, or "(none notable)" when the
// mask holds only non-notable capabilities.
func FormatNotableCaps(mask uint64) string {
	present := DecodeCaps(mask)
	if len(present) == 0 {
		return "(none)"
	}
	var notable []string
	hidden := 0
	for _, c := range present {
		if c.Notable() {
			notable = append(notable, c.ShortName())
		} else {
			hidden++
		}
	}
	if len(notable) == 0 {
		return "(none notable)"
	}
	out := strings.Join(notable, " ")
	if hidden > 0 {
		out += fmt.Sprintf(" (+%d)", hidden)
	}
	return out
}
