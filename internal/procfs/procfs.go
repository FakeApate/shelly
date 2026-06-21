package procfs

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcState is the single-character process state from field (3) of
// /proc/<pid>/stat. Its String method decodes the character into the meaning
// documented in proc(5). The underlying byte is the raw character, so
// byte(state) or fmt.Sprintf("%c", state) recovers the original letter.
type ProcState byte

// Process state characters, per proc(5). Some are historical and only appear
// on older kernels; the comments note the relevant kernel ranges.
const (
	StateRunning     ProcState = 'R' // Running
	StateSleeping    ProcState = 'S' // Sleeping in an interruptible wait
	StateDiskSleep   ProcState = 'D' // Waiting in uninterruptible disk sleep
	StateZombie      ProcState = 'Z' // Zombie
	StateStopped     ProcState = 'T' // Stopped (on a signal) / (pre-2.6.33) trace stopped
	StateTracingStop ProcState = 't' // Tracing stop (Linux 2.6.33 onward)
	StatePaging      ProcState = 'W' // Paging (pre-2.6.0); also "Waking" on 2.6.33-3.13
	StateDead        ProcState = 'X' // Dead (Linux 2.6.0 onward)
	StateDeadOld     ProcState = 'x' // Dead (Linux 2.6.33 to 3.13 only)
	StateWakeKill    ProcState = 'K' // Wakekill (Linux 2.6.33 to 3.13 only)
	StateParked      ProcState = 'P' // Parked (Linux 3.9 to 3.13 only)
	StateIdle        ProcState = 'I' // Idle (Linux 4.14 onward)
)

// String returns a human-readable description of the process state. Unknown
// characters are reported verbatim so the value is never silently lost.
func (s ProcState) String() string {
	switch s {
	case StateRunning:
		return "running"
	case StateSleeping:
		return "sleeping"
	case StateDiskSleep:
		return "uninterruptible sleep"
	case StateZombie:
		return "zombie"
	case StateStopped:
		return "stopped"
	case StateTracingStop:
		return "tracing stop"
	case StatePaging:
		return "waking" // 'W': "paging" pre-2.6.0, "waking" on 2.6.33-3.13
	case StateDead, StateDeadOld:
		return "dead"
	case StateWakeKill:
		return "wakekill"
	case StateParked:
		return "parked"
	case StateIdle:
		return "idle"
	case 0:
		return "unset"
	default:
		return fmt.Sprintf("unknown (%c)", byte(s))
	}
}

// ProcStat holds the parsed contents of /proc/<pid>/stat.
//
// Fields are listed in the same order as proc(5), with the original man-page
// name and scanf specifier noted in comments. Integer widths and signedness
// match the kernel's format: %u -> uint, %lu/%llu -> uint64, %ld -> int64,
// %d -> int. Fields marked [PT] are zero unless the ptrace access-mode check
// passes (see proc(5)).
type ProcStat struct {
	PID     int       // (1)  pid          %d
	Comm    string    // (2)  comm         %s   (executable name, was paren-wrapped)
	State   ProcState // (3)  state     %c   (R, S, D, Z, T, t, W, X, x, K, P, I)
	PPID    int       // (4)  ppid         %d
	PGrp    int       // (5)  pgrp         %d
	Session int       // (6)  session      %d
	TTYNr   int       // (7)  tty_nr       %d
	TPGID   int       // (8)  tpgid        %d
	Flags   uint      // (9)  flags        %u

	MinFlt  uint64 // (10) minflt      %lu
	CMinFlt uint64 // (11) cminflt     %lu
	MajFlt  uint64 // (12) majflt      %lu
	CMajFlt uint64 // (13) cmajflt     %lu

	UTime  uint64 // (14) utime       %lu  (clock ticks)
	STime  uint64 // (15) stime       %lu  (clock ticks)
	CUTime int64  // (16) cutime      %ld  (clock ticks)
	CSTime int64  // (17) cstime      %ld  (clock ticks)

	Priority    int64 // (18) priority    %ld
	Nice        int64 // (19) nice        %ld
	NumThreads  int64 // (20) num_threads %ld
	ITRealValue int64 // (21) itrealvalue %ld  (no longer maintained; 0)

	StartTime uint64 // (22) starttime   %llu (clock ticks since boot)
	VSize     uint64 // (23) vsize       %lu  (bytes)
	RSS       int64  // (24) rss         %ld  (pages)
	RSSLim    uint64 // (25) rsslim      %lu  (bytes)

	StartCode  uint64 // (26) startcode   %lu  [PT]
	EndCode    uint64 // (27) endcode     %lu  [PT]
	StartStack uint64 // (28) startstack  %lu  [PT]
	KStkESP    uint64 // (29) kstkesp     %lu  [PT]
	KStkEIP    uint64 // (30) kstkeip     %lu  [PT]

	Signal    uint64 // (31) signal      %lu  (obsolete; use /proc/pid/status)
	Blocked   uint64 // (32) blocked     %lu  (obsolete)
	SigIgnore uint64 // (33) sigignore   %lu  (obsolete)
	SigCatch  uint64 // (34) sigcatch    %lu  (obsolete)
	WChan     uint64 // (35) wchan       %lu  [PT]
	NSwap     uint64 // (36) nswap       %lu  (not maintained)
	CNSwap    uint64 // (37) cnswap      %lu  (not maintained)

	ExitSignal int  // (38) exit_signal %d
	Processor  int  // (39) processor   %d
	RTPriority uint // (40) rt_priority %u
	Policy     uint // (41) policy      %u

	DelayAcctBlkIOTicks uint64 // (42) delayacct_blkio_ticks %llu
	GuestTime           uint64 // (43) guest_time            %lu
	CGuestTime          int64  // (44) cguest_time           %ld

	StartData uint64 // (45) start_data  %lu  [PT]
	EndData   uint64 // (46) end_data    %lu  [PT]
	StartBrk  uint64 // (47) start_brk   %lu  [PT]
	ArgStart  uint64 // (48) arg_start   %lu  [PT]
	ArgEnd    uint64 // (49) arg_end     %lu  [PT]
	EnvStart  uint64 // (50) env_start   %lu  [PT]
	EnvEnd    uint64 // (51) env_end     %lu  [PT]
	ExitCode  int    // (52) exit_code   %d   [PT]
}

// statFormat scans fields (3) state through (52) exit_code. comm (field 2) can
// contain spaces and parentheses, so it is extracted before scanning and is
// not part of this format. State is read with %s (a single-rune token); every
// remaining field is an integer read with %d, whose width/signedness is taken
// from the destination pointer's type.
var statFormat = "%s" + strings.Repeat(" %d", 49)

// ParseStat parses the raw contents of a /proc/<pid>/stat file.
//
// The comm field is delimited by the first '(' and the last ')' so that
// executable names containing spaces or parentheses parse correctly. On a
// short read (e.g. an older kernel exposing fewer than 52 fields) it returns
// the partially populated struct together with an error describing how many
// fields were parsed.
func ParseStat(data []byte) (*ProcStat, error) {
	line := string(data)

	open := strings.IndexByte(line, '(')
	closeParen := strings.LastIndexByte(line, ')')
	if open < 0 || closeParen < 0 || closeParen < open {
		return nil, fmt.Errorf("procfs: malformed stat, missing comm parentheses: %q", line)
	}

	s := &ProcStat{}

	pid, err := strconv.Atoi(strings.TrimSpace(line[:open]))
	if err != nil {
		return nil, fmt.Errorf("procfs: parsing pid: %w", err)
	}
	s.PID = pid
	s.Comm = line[open+1 : closeParen]

	rest := strings.TrimSpace(line[closeParen+1:])

	var state string
	n, err := fmt.Sscanf(rest, statFormat,
		&state,                 // (3)  state
		&s.PPID,                // (4)  ppid
		&s.PGrp,                // (5)  pgrp
		&s.Session,             // (6)  session
		&s.TTYNr,               // (7)  tty_nr
		&s.TPGID,               // (8)  tpgid
		&s.Flags,               // (9)  flags
		&s.MinFlt,              // (10) minflt
		&s.CMinFlt,             // (11) cminflt
		&s.MajFlt,              // (12) majflt
		&s.CMajFlt,             // (13) cmajflt
		&s.UTime,               // (14) utime
		&s.STime,               // (15) stime
		&s.CUTime,              // (16) cutime
		&s.CSTime,              // (17) cstime
		&s.Priority,            // (18) priority
		&s.Nice,                // (19) nice
		&s.NumThreads,          // (20) num_threads
		&s.ITRealValue,         // (21) itrealvalue
		&s.StartTime,           // (22) starttime
		&s.VSize,               // (23) vsize
		&s.RSS,                 // (24) rss
		&s.RSSLim,              // (25) rsslim
		&s.StartCode,           // (26) startcode
		&s.EndCode,             // (27) endcode
		&s.StartStack,          // (28) startstack
		&s.KStkESP,             // (29) kstkesp
		&s.KStkEIP,             // (30) kstkeip
		&s.Signal,              // (31) signal
		&s.Blocked,             // (32) blocked
		&s.SigIgnore,           // (33) sigignore
		&s.SigCatch,            // (34) sigcatch
		&s.WChan,               // (35) wchan
		&s.NSwap,               // (36) nswap
		&s.CNSwap,              // (37) cnswap
		&s.ExitSignal,          // (38) exit_signal
		&s.Processor,           // (39) processor
		&s.RTPriority,          // (40) rt_priority
		&s.Policy,              // (41) policy
		&s.DelayAcctBlkIOTicks, // (42) delayacct_blkio_ticks
		&s.GuestTime,           // (43) guest_time
		&s.CGuestTime,          // (44) cguest_time
		&s.StartData,           // (45) start_data
		&s.EndData,             // (46) end_data
		&s.StartBrk,            // (47) start_brk
		&s.ArgStart,            // (48) arg_start
		&s.ArgEnd,              // (49) arg_end
		&s.EnvStart,            // (50) env_start
		&s.EnvEnd,              // (51) env_end
		&s.ExitCode,            // (52) exit_code
	)
	if len(state) > 0 {
		s.State = ProcState(state[0])
	}
	if err != nil {
		// n counts fields after comm; +2 for the pid and comm parsed above.
		return s, fmt.Errorf("procfs: parsed %d/52 fields: %w", n+2, err)
	}

	return s, nil
}

// ReadStat reads and parses /proc/<pid>/stat for the given process ID.
func ReadStat(pid string) (*ProcStat, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%s/stat", pid))
	if err != nil {
		return nil, err
	}
	return ParseStat(data)
}
