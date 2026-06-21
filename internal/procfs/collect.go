package procfs

import (
	"os"
	"sort"
	"strconv"
)

// CollectProcs reads /proc and returns the status of every process (all UIDs),
// sorted by PID. Processes that vanish mid-scan are skipped.
func CollectProcs() ([]*ProcStatus, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var procs []*ProcStatus
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue // not a PID directory
		}
		st, err := ReadStatus(e.Name())
		if err != nil {
			continue
		}
		procs = append(procs, st)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].Pid < procs[j].Pid })
	return procs, nil
}

// CallerCreds returns the caller's real UID/GID and whether it effectively holds
// CAP_SYS_PTRACE (read from /proc/self/status).
func CallerCreds() (uid, gid uint32, canPtrace bool) {
	uid = uint32(os.Getuid())
	gid = uint32(os.Getgid())
	if self, err := ReadStatus("self"); err == nil {
		canPtrace = self.HasEffectiveCap(CAP_SYS_PTRACE)
	}
	return
}

// Reachable reports whether the caller could ptrace-attach to t at the
// credential level — its real/effective/saved UID and GID all match the
// caller's, or the caller holds CAP_SYS_PTRACE. It does not account for Yama
// ptrace_scope or the target's dumpable flag.
func Reachable(t *ProcStatus, uid, gid uint32, canPtrace bool) bool {
	if canPtrace {
		return true
	}
	uok := uid == t.Uid[0] && uid == t.Uid[1] && uid == t.Uid[2]
	gok := gid == t.Gid[0] && gid == t.Gid[1] && gid == t.Gid[2]
	return uok && gok
}

// MapsSymbol renders a MapsStatus as a single glyph: ✓ present, ○ empty
// (e.g. a kernel thread), ? unreadable.
func MapsSymbol(s MapsStatus) string {
	switch s {
	case MapsPresent:
		return "✓"
	case MapsNone:
		return "○" // empty maps (e.g. a kernel thread)
	default:
		return "?" // unreadable
	}
}

// ReachSymbol renders ptrace reachability as ✓ (can attach) or ✗ (cannot).
func ReachSymbol(ok bool) string {
	if ok {
		return "✓"
	}
	return "✗"
}
