package procfs

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// YamaScope is the value of the Yama LSM's ptrace_scope sysctl
// (/proc/sys/kernel/yama/ptrace_scope). It is the system-wide gate on who may
// PTRACE_ATTACH to a process — and therefore who may use
// process_vm_readv/writev(2) or open /proc/<pid>/mem against a non-child. See
// Documentation/admin-guide/LSM/Yama.rst.
type YamaScope int

const (
	// YamaUnavailable: the sysctl is absent (Yama not built in or not enabled),
	// so only the classic ptrace access-mode rules apply.
	YamaUnavailable YamaScope = -1
	// YamaClassic (0): any process may attach to another with the same UID,
	// subject only to the standard ptrace access-mode check.
	YamaClassic YamaScope = 0
	// YamaRestricted (1, the common distro default): a process may attach only
	// to its own descendants, unless the target opts in via PR_SET_PTRACER or
	// the caller holds CAP_SYS_PTRACE.
	YamaRestricted YamaScope = 1
	// YamaAdminOnly (2): only callers with CAP_SYS_PTRACE may attach.
	YamaAdminOnly YamaScope = 2
	// YamaNoAttach (3): no process may attach; cannot be lowered without a
	// reboot.
	YamaNoAttach YamaScope = 3
)

// String returns a human-readable description of the scope.
func (s YamaScope) String() string {
	switch s {
	case YamaUnavailable:
		return "unavailable (Yama not enabled)"
	case YamaClassic:
		return "0 classic (any same-UID process)"
	case YamaRestricted:
		return "1 restricted (descendants only; or PR_SET_PTRACER / CAP_SYS_PTRACE)"
	case YamaAdminOnly:
		return "2 admin-only (CAP_SYS_PTRACE required)"
	case YamaNoAttach:
		return "3 no-attach (disabled until reboot)"
	default:
		return fmt.Sprintf("unknown (%d)", int(s))
	}
}

// ReadYamaScope reads the Yama ptrace_scope sysctl. If the file does not exist
// (Yama not enabled), it returns YamaUnavailable with a nil error.
func ReadYamaScope() (YamaScope, error) {
	data, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil {
		if os.IsNotExist(err) {
			return YamaUnavailable, nil
		}
		return YamaUnavailable, fmt.Errorf("procfs: reading yama ptrace_scope: %w", err)
	}
	return parseYamaScope(string(data))
}

// parseYamaScope parses the single-integer contents of the sysctl.
func parseYamaScope(s string) (YamaScope, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return YamaUnavailable, fmt.Errorf("procfs: parsing yama ptrace_scope %q: %w", s, err)
	}
	return YamaScope(n), nil
}
