package procfs

import (
	"fmt"
	"os"
	"strings"
)

// HostUserNS returns the user-namespace link of the calling process, in the
// kernel's "user:[<inode>]" form. When the tool runs normally on the host (not
// inside a container), this identifies the initial/host user namespace and
// serves as the reference for spotting processes whose capabilities are
// namespace-scoped rather than host-wide. Returns "" if it cannot be read.
//
// Caveat: if the scanner itself is started inside a container, this is that
// container's user namespace, and host processes will look like descendants.
func HostUserNS() string {
	link, _ := os.Readlink("/proc/self/ns/user")
	return link
}

// UserNS returns a process's user-namespace identifier ("user:[<inode>]").
// Reading the link is governed by a PTRACE_MODE_READ_FSCREDS check on the
// target, which passes for processes the caller owns.
func UserNS(pid int) (string, error) {
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/user", pid))
	if err != nil {
		return "", fmt.Errorf("procfs: reading user namespace of %d: %w", pid, err)
	}
	return link, nil
}

// DescendantUserNS reports whether the process at pid lives in a user namespace
// other than ref (typically HostUserNS()). A descendant namespace means the
// process's capabilities apply only within that namespace, not on the host.
// ok is false when the namespace link cannot be read (process gone, no
// permission) or ref is empty, so callers can distinguish "host" from
// "unknown".
func DescendantUserNS(pid int, ref string) (descendant, ok bool) {
	if ref == "" {
		return false, false
	}
	link, err := UserNS(pid)
	if err != nil {
		return false, false
	}
	return link != ref, true
}

// NamespaceMarker summarizes a process's namespacing relative to hostUserNS,
// combining PID-namespace nesting (from NSpid, always readable) with
// user-namespace status (from /proc/<pid>/ns/user, often unreadable for
// descendant namespaces). It returns one of:
//
//   - host PID and user namespace
//     pidns         nested PID namespace only
//     userns        descendant user namespace (link readable and differs)
//     userns?       user-namespace link unreadable — for an owned process this
//     almost always means an inaccessible descendant user ns
//
// with the two parts joined by "+" when both apply (e.g. "pidns+userns?").
func NamespaceMarker(st *ProcStatus, hostUserNS string) string {
	var parts []string
	if st.InNestedPIDNamespace() {
		parts = append(parts, "pidns")
	}
	switch desc, ok := DescendantUserNS(st.Pid, hostUserNS); {
	case ok && desc:
		parts = append(parts, "userns")
	case !ok:
		parts = append(parts, "userns?")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "+")
}
