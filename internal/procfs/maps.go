package procfs

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Perms is the permission/sharing field of a memory mapping (the "rwxp" column
// of /proc/<pid>/maps), stored as a bitmask.
type Perms uint8

const (
	PermRead   Perms = 1 << iota // r
	PermWrite                    // w
	PermExec                     // x
	PermShared                   // s (private/copy-on-write when unset, shown as 'p')
)

func (p Perms) Readable() bool   { return p&PermRead != 0 }
func (p Perms) Writable() bool   { return p&PermWrite != 0 }
func (p Perms) Executable() bool { return p&PermExec != 0 }
func (p Perms) Shared() bool     { return p&PermShared != 0 }

// String renders the permissions in the kernel's "rwxp"/"r-xs" form.
func (p Perms) String() string {
	buf := [4]byte{'-', '-', '-', 'p'}
	if p.Readable() {
		buf[0] = 'r'
	}
	if p.Writable() {
		buf[1] = 'w'
	}
	if p.Executable() {
		buf[2] = 'x'
	}
	if p.Shared() {
		buf[3] = 's'
	}
	return string(buf[:])
}

// parsePerms decodes a 4-character permission string ("rwxp"). Missing or
// short input simply yields the flags that are present.
func parsePerms(s string) Perms {
	var p Perms
	if len(s) > 0 && s[0] == 'r' {
		p |= PermRead
	}
	if len(s) > 1 && s[1] == 'w' {
		p |= PermWrite
	}
	if len(s) > 2 && s[2] == 'x' {
		p |= PermExec
	}
	if len(s) > 3 && s[3] == 's' {
		p |= PermShared
	}
	return p
}

// Mapping is a single virtual-memory region from /proc/<pid>/maps.
type Mapping struct {
	Start  uint64 // inclusive start address
	End    uint64 // exclusive end address
	Perms  Perms  // r/w/x and private/shared
	Offset uint64 // offset into the mapped file (file-backed regions)
	Dev    string // device as "major:minor" in hex, e.g. "fd:01" ("00:00" if none)
	Inode  uint64 // inode of the mapped file (0 for anonymous regions)
	Path   string // pathname, a pseudo-region like "[stack]", or "" (anonymous)
}

// Size returns the length of the mapping in bytes.
func (m Mapping) Size() uint64 { return m.End - m.Start }

func (m Mapping) Readable() bool   { return m.Perms.Readable() }
func (m Mapping) Writable() bool   { return m.Perms.Writable() }
func (m Mapping) Executable() bool { return m.Perms.Executable() }
func (m Mapping) Shared() bool     { return m.Perms.Shared() }

// IsFileBacked reports whether the mapping is backed by a file on disk (as
// opposed to anonymous memory or a kernel pseudo-region like [stack]).
func (m Mapping) IsFileBacked() bool {
	return m.Path != "" && !strings.HasPrefix(m.Path, "[")
}

// IsAnonymous reports whether the mapping is anonymous memory: no pathname, or
// a kernel-assigned anonymous name like "[anon:...]".
func (m Mapping) IsAnonymous() bool {
	return m.Path == "" || strings.HasPrefix(m.Path, "[anon")
}

// IsStack reports whether this is the main thread's stack region.
func (m Mapping) IsStack() bool { return m.Path == "[stack]" }

// IsHeap reports whether this is the program break heap region.
func (m Mapping) IsHeap() bool { return m.Path == "[heap]" }

// Deleted reports whether the backing file has been unlinked or replaced; the
// kernel marks such mappings with a " (deleted)" suffix.
func (m Mapping) Deleted() bool { return strings.HasSuffix(m.Path, " (deleted)") }

// String renders the mapping roughly as it appears in /proc/<pid>/maps.
func (m Mapping) String() string {
	s := fmt.Sprintf("%012x-%012x %s", m.Start, m.End, m.Perms)
	if m.Path != "" {
		s += " " + m.Path
	}
	return s
}

// ParseMaps parses the raw contents of a /proc/<pid>/maps file into mappings,
// preserving file order (which is ascending by address).
func ParseMaps(data []byte) ([]Mapping, error) {
	var maps []Mapping
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		m, err := parseMapLine(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("procfs: maps line %d: %w", n, err)
		}
		maps = append(maps, m)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("procfs: reading maps: %w", err)
	}
	return maps, nil
}

// ReadMaps reads and parses /proc/<pid>/maps for the given process ID.
func ReadMaps(pid string) ([]Mapping, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%s/maps", pid))
	if err != nil {
		return nil, err
	}
	return ParseMaps(data)
}

// MapsStatus indicates whether a process exposes memory mappings.
type MapsStatus int

const (
	MapsUnknown MapsStatus = iota // unreadable (permission denied, or process gone)
	MapsNone                      // empty maps — e.g. a kernel thread with no userspace address space
	MapsPresent                   // has mappings — a userspace process
)

// jitZoneStart marks the high mmap zone (shared libs / anonymous mmaps). An
// anonymous rwx region here is almost always a JIT code cache.
const jitZoneStart = 0x7f0000000000

// LikelyJIT reports whether an rwx region looks like a JIT code cache: an
// anonymous, writable+executable mapping in the high mmap zone. Such regions
// are actively managed by a runtime (V8, JVM, …) and make poor, racy injection
// targets. A *notable* rwx region is the opposite — rwx but NOT a likely JIT
// cache (low address, or file-backed).
func (m Mapping) LikelyJIT() bool {
	return m.Writable() && m.Executable() && m.IsAnonymous() && m.Start >= jitZoneStart
}

// ProbeMaps reports whether /proc/<pid>/maps has any content, and whether any
// region is a *notable* rwx region (rwx that is not a likely JIT cache). It
// scans lines rather than parsing, returning early on the first notable rwx.
func ProbeMaps(pid string) (status MapsStatus, notableRWX bool) {
	f, err := os.Open(fmt.Sprintf("/proc/%s/maps", pid))
	if err != nil {
		return MapsUnknown, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	any := false
	for sc.Scan() {
		any = true
		if _, notable := classifyRWXLine(sc.Text()); notable {
			return MapsPresent, true
		}
	}
	if err := sc.Err(); err != nil {
		return MapsUnknown, false
	}
	if !any {
		return MapsNone, false
	}
	return MapsPresent, false
}

// classifyRWXLine reports, for one /proc/<pid>/maps line, whether it is an rwx
// region and whether that region is notable (rwx but not a likely JIT cache).
func classifyRWXLine(line string) (rwx, notable bool) {
	f := strings.Fields(line)
	if len(f) < 5 {
		return false, false
	}
	p := f[1]
	if !(len(p) >= 3 && p[0] == 'r' && p[1] == 'w' && p[2] == 'x') {
		return false, false
	}
	start := parseStartAddr(f[0])
	anon := len(f) < 6 || strings.HasPrefix(f[5], "[anon")
	return true, start < jitZoneStart || !anon
}

func parseStartAddr(field string) uint64 {
	if i := strings.IndexByte(field, '-'); i >= 0 {
		v, _ := strconv.ParseUint(field[:i], 16, 64)
		return v
	}
	return 0
}

// parseMapLine parses one line: "start-end perms offset dev inode pathname".
func parseMapLine(line string) (Mapping, error) {
	// Fields 1-5 are single tokens; the pathname (field 6+) may contain spaces
	// (e.g. the " (deleted)" suffix), so it is rejoined from the remainder.
	f := strings.Fields(line)
	if len(f) < 5 {
		return Mapping{}, fmt.Errorf("expected at least 5 fields, got %d: %q", len(f), line)
	}

	start, end, err := parseAddrRange(f[0])
	if err != nil {
		return Mapping{}, err
	}
	offset, err := strconv.ParseUint(f[2], 16, 64)
	if err != nil {
		return Mapping{}, fmt.Errorf("offset %q: %w", f[2], err)
	}
	inode, err := strconv.ParseUint(f[4], 10, 64)
	if err != nil {
		return Mapping{}, fmt.Errorf("inode %q: %w", f[4], err)
	}

	m := Mapping{
		Start:  start,
		End:    end,
		Perms:  parsePerms(f[1]),
		Offset: offset,
		Dev:    f[3],
		Inode:  inode,
	}
	if len(f) > 5 {
		m.Path = strings.Join(f[5:], " ")
	}
	return m, nil
}

// parseAddrRange parses a "start-end" pair of hex addresses.
func parseAddrRange(s string) (start, end uint64, err error) {
	dash := strings.IndexByte(s, '-')
	if dash < 0 {
		return 0, 0, fmt.Errorf("address range %q missing '-'", s)
	}
	start, err = strconv.ParseUint(s[:dash], 16, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("start address %q: %w", s[:dash], err)
	}
	end, err = strconv.ParseUint(s[dash+1:], 16, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("end address %q: %w", s[dash+1:], err)
	}
	return start, end, nil
}

// Filter returns the mappings for which pred returns true, preserving order.
func Filter(ms []Mapping, pred func(Mapping) bool) []Mapping {
	var out []Mapping
	for _, m := range ms {
		if pred(m) {
			out = append(out, m)
		}
	}
	return out
}

// Writable returns the writable mappings — candidates for landing data via
// process_vm_writev(2), which honors page protection.
func Writable(ms []Mapping) []Mapping { return Filter(ms, Mapping.Writable) }

// Executable returns the executable mappings — where code already runs.
func Executable(ms []Mapping) []Mapping { return Filter(ms, Mapping.Executable) }

// RWX returns mappings that are both writable and executable: the ideal
// injection target, since shellcode can be written there and run in place.
func RWX(ms []Mapping) []Mapping {
	return Filter(ms, func(m Mapping) bool { return m.Writable() && m.Executable() })
}
