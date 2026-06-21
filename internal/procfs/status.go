package procfs

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcStatus holds the interesting fields of /proc/<pid>/status, the
// human-readable "Key:\tValue" companion to /proc/<pid>/stat. Only the fields
// useful for process inspection and ptrace-free injection feasibility are
// parsed; unrecognized lines are ignored. Numeric fields that fail to parse
// are left zero, since the kernel's format is stable.
type ProcStatus struct {
	// Identity & state
	Name      string    // Name      (comm; may contain spaces, truncated to 15)
	Umask     string    // Umask     (octal, e.g. "0022"; absent for kernel threads)
	State     ProcState // State     (decoded via ProcState, e.g. 'S' -> "sleeping")
	Pid       int       // Pid
	PPid      int       // PPid
	TracerPid int       // TracerPid (0 if not being traced)
	Threads   int       // Threads

	// Namespaces: the process's PID/TGID as seen in each PID namespace it
	// belongs to, outermost (the one /proc was read from) first. More than one
	// entry means the process is in a nested PID namespace, e.g. a container.
	// Present since Linux 4.1.
	NSpid  []int // NSpid
	NStgid []int // NStgid

	// Credentials, each ordered [real, effective, saved-set, filesystem].
	Uid    [4]uint32 // Uid
	Gid    [4]uint32 // Gid
	Groups []uint32  // Groups (supplementary group IDs)

	// Capability bitmasks (hex in the file). Decode with the Cap helpers, e.g.
	// CAP_SYS_PTRACE.Set(s.CapEff) or FormatCaps(s.CapEff).
	CapInh uint64 // CapInh (inheritable)
	CapPrm uint64 // CapPrm (permitted)
	CapEff uint64 // CapEff (effective — what is actually checked)
	CapBnd uint64 // CapBnd (bounding set)
	CapAmb uint64 // CapAmb (ambient)

	// Security knobs relevant to injecting syscall-making code.
	NoNewPrivs bool // NoNewPrivs (1 -> no_new_privs is set)
	Seccomp    int  // Seccomp    (0 disabled, 1 strict, 2 filter)
}

// ParseStatus parses the raw contents of a /proc/<pid>/status file.
func ParseStatus(data []byte) (*ProcStatus, error) {
	s := &ProcStatus{}

	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		// Each line is "Key:\tValue"; cut on the first ':' so values that
		// themselves contain ':' (or spaces) stay intact.
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)

		switch key {
		case "Name":
			s.Name = val
		case "Umask":
			s.Umask = val
		case "State":
			if len(val) > 0 {
				s.State = ProcState(val[0]) // e.g. "S (sleeping)" -> 'S'
			}
		case "Pid":
			s.Pid = atoiOr(val)
		case "PPid":
			s.PPid = atoiOr(val)
		case "TracerPid":
			s.TracerPid = atoiOr(val)
		case "Threads":
			s.Threads = atoiOr(val)
		case "NSpid":
			s.NSpid = parseIntList(val)
		case "NStgid":
			s.NStgid = parseIntList(val)
		case "Uid":
			s.Uid = parseIDQuad(val)
		case "Gid":
			s.Gid = parseIDQuad(val)
		case "Groups":
			s.Groups = parseUint32List(val)
		case "CapInh":
			s.CapInh = parseHexOr(val)
		case "CapPrm":
			s.CapPrm = parseHexOr(val)
		case "CapEff":
			s.CapEff = parseHexOr(val)
		case "CapBnd":
			s.CapBnd = parseHexOr(val)
		case "CapAmb":
			s.CapAmb = parseHexOr(val)
		case "NoNewPrivs":
			s.NoNewPrivs = val == "1"
		case "Seccomp":
			s.Seccomp = atoiOr(val)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("procfs: reading status: %w", err)
	}
	if s.Name == "" && s.Pid == 0 {
		return nil, fmt.Errorf("procfs: no recognizable status fields found")
	}

	return s, nil
}

// ReadStatus reads and parses /proc/<pid>/status for the given process ID.
func ReadStatus(pid string) (*ProcStatus, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%s/status", pid))
	if err != nil {
		return nil, err
	}
	return ParseStatus(data)
}

// HasEffectiveCap reports whether the process holds capability c in its
// effective set (CapEff). Parse /proc/self/status to learn the caller's own
// capabilities, or a target's to gauge how privileged it is.
func (s *ProcStatus) HasEffectiveCap(c Cap) bool {
	return c.Set(s.CapEff)
}

// EffectiveCaps returns the decoded effective capability set (CapEff).
func (s *ProcStatus) EffectiveCaps() []Cap {
	return DecodeCaps(s.CapEff)
}

// InNestedPIDNamespace reports whether the process is in a PID namespace below
// the one /proc was read from — true when NSpid lists more than one PID (the
// process has an inner-namespace PID too), as for processes inside containers.
func (s *ProcStatus) InNestedPIDNamespace() bool {
	return len(s.NSpid) > 1
}

// atoiOr parses a base-10 int, returning 0 on failure.
func atoiOr(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// parseHexOr parses a 64-bit hex value (no "0x" prefix), returning 0 on failure.
func parseHexOr(s string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 16, 64)
	return n
}

// parseIDQuad parses up to four whitespace-separated uint32 IDs into a fixed
// array ordered [real, effective, saved-set, filesystem].
func parseIDQuad(s string) [4]uint32 {
	var q [4]uint32
	for i, f := range strings.Fields(s) {
		if i >= len(q) {
			break
		}
		v, _ := strconv.ParseUint(f, 10, 32)
		q[i] = uint32(v)
	}
	return q
}

// parseIntList parses a whitespace-separated list of base-10 ints.
func parseIntList(s string) []int {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return nil
	}
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		n, _ := strconv.Atoi(f)
		out = append(out, n)
	}
	return out
}

// parseUint32List parses a whitespace-separated list of uint32 values.
func parseUint32List(s string) []uint32 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return nil
	}
	out := make([]uint32, 0, len(fields))
	for _, f := range fields {
		v, _ := strconv.ParseUint(f, 10, 32)
		out = append(out, uint32(v))
	}
	return out
}
