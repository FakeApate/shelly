package inject

import (
	"debug/elf"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"codeberg.org/happyduck/shelly/internal/procfs"
)

// technique is one selectable injection method. run executes against the target;
// for ptrace techniques it runs inside an attached session (t is the tracer, the
// target stopped), for ptraceFree ones t is nil and the target keeps running.
// arg is the method-specific argument (a .so path, a symbol name, …).
type technique struct {
	name        string
	desc        string
	ptraceFree  bool
	usesPayload bool   // runs a selectable shellcode payload (see payloads.go)
	argHint     string // label for the method's argument; "" = takes no argument
	argRequired bool
	argIsFile   bool // the argument is a filesystem path (enables Tab completion)
	run         func(t *tracer, pid int, arg string) error
}

// Name, Desc, ArgHint and UsesPayload expose a technique's display metadata to
// callers outside this package (the TUI's injection picker) without leaking the
// struct internals.
func (t technique) Name() string      { return t.name }
func (t technique) Desc() string      { return t.desc }
func (t technique) ArgHint() string   { return t.argHint }
func (t technique) UsesPayload() bool { return t.usesPayload }
func (t technique) ArgRequired() bool { return t.argRequired }
func (t technique) ArgIsFile() bool   { return t.argIsFile }
func (t technique) PtraceFree() bool  { return t.ptraceFree }

var Techniques = []technique{
	{name: "mmap-stub", desc: "remote-mmap an rwx region and run a shellcode payload (then restore)", usesPayload: true, argHint: "payload (name[:text] or .bin path)", run: techMmapStub},
	{name: "code-cave", desc: "overwrite first exec region, hijack RIP, run payload to int3, restore", usesPayload: true, argHint: "payload (name[:text] or .bin path)", run: techCodeCave},
	{name: "dlopen", desc: "load a .so agent into the target via __libc_dlopen_mode", argHint: ".so path", argRequired: true, argIsFile: true, run: techDlopen},
	{name: "procmem-hijack", desc: "NO ptrace: patch a function via /proc/<pid>/mem; target's own call runs it", argHint: "symbol to hijack", argRequired: true, ptraceFree: true, run: techProcmemHijack},
}

func findTechnique(name string) *technique {
	for i := range Techniques {
		if Techniques[i].name == name {
			return &Techniques[i]
		}
	}
	return nil
}

// InjectCmd implements `shelly inject [--list] --method=<name> <pid> [arg]`.
func InjectCmd(args []string) {
	fs := flag.NewFlagSet("inject", flag.ExitOnError)
	method := fs.String("method", "", "injection technique (see --list)")
	list := fs.Bool("list", false, "list available techniques and exit")
	listPayloads := fs.Bool("list-payloads", false, "list built-in shellcode payloads and exit")
	_ = fs.Parse(args)

	if *list {
		fmt.Println("techniques:")
		for _, t := range Techniques {
			fmt.Printf("  %-14s %s\n", t.name, t.desc)
		}
		return
	}
	if *listPayloads {
		fmt.Println("payloads (for code-cave / mmap-stub; pass as the [arg], optionally name:text):")
		for _, p := range Payloads {
			fmt.Printf("  %-14s %s\n", p.name, p.desc)
		}
		fmt.Printf("  %-14s %s\n", "<file.bin>", "a custom raw shellcode file, used verbatim (must end in int3)")
		return
	}

	rest := fs.Args()
	tech := findTechnique(*method)
	if tech == nil || len(rest) < 1 {
		fmt.Fprintln(os.Stderr, "usage: shelly inject --method=<name> <pid> [arg]   (--list to see methods)")
		os.Exit(2)
	}
	pid, err := strconv.Atoi(rest[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "shelly: bad pid:", rest[0])
		os.Exit(2)
	}
	arg := ""
	if len(rest) > 1 {
		arg = rest[1]
	}
	var rerr error
	if tech.ptraceFree {
		rerr = tech.run(nil, pid, arg) // no ptrace: target keeps running
	} else {
		rerr = injectSession(pid, func(t *tracer) error { return tech.run(t, pid, arg) })
	}
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "shelly:", rerr)
		os.Exit(1)
	}
}

// runStub points RIP at addr, runs to the int3 the stub ends with, and restores
// the original registers so the target resumes where it was. Returns the
// registers captured at the trap (rax = the stub's syscall result).
func (t *tracer) runStub(addr uint64) (unix.PtraceRegs, error) {
	saved, err := t.getRegs()
	if err != nil {
		return saved, err
	}
	r := saved
	r.Rip = addr
	// Clear rax/orig_rax so the kernel's syscall-restart logic doesn't fire: if
	// the target was stopped mid-syscall with rax = -ERESTART*, resuming would
	// rewind RIP by 2 and rewrite rax before our code runs.
	r.Rax = 0
	r.Orig_rax = ^uint64(0)
	if err := t.setRegs(&r); err != nil {
		return saved, err
	}
	if _, err := t.contUntilTrap(); err != nil {
		return saved, err
	}
	out, err := t.getRegs()
	if err != nil {
		return saved, err
	}
	return out, t.setRegs(&saved) // restore
}

// contUntilTrap resumes the tracee and waits until it stops on a breakpoint
// (SIGTRAP from our int3), forwarding any other signal-delivery-stop back to the
// tracee so the target behaves normally — e.g. a SIGCHLD raised when injected
// code fork()s (dlopen's constructor calling system()). It errors if the target
// exits or is killed before trapping.
func (t *tracer) contUntilTrap() (unix.WaitStatus, error) {
	var ws unix.WaitStatus
	sig := 0
	for {
		if err := unix.PtraceCont(t.pid, sig); err != nil {
			return ws, err
		}
		if _, err := unix.Wait4(t.pid, &ws, 0, nil); err != nil {
			return ws, err
		}
		switch {
		case ws.Exited():
			return ws, fmt.Errorf("target exited (code %d) while running injected code", ws.ExitStatus())
		case ws.Signaled():
			return ws, fmt.Errorf("target killed by %v while running injected code", ws.Signal())
		case ws.StopSignal() == unix.SIGTRAP:
			return ws, nil
		default:
			sig = int(ws.StopSignal()) // forward it on the next resume
		}
	}
}

// techMmapStub mmaps a fresh rwx region sized to the chosen payload, runs the
// payload there to its trailing int3, and restores the registers — proving
// in-process execution without clobbering the target's code. arg selects the
// payload (see resolvePayload). The rwx region is left mapped.
func techMmapStub(t *tracer, pid int, arg string) error {
	region, rax, err := t.runMmapPayload(pid, func(r uint64) ([]byte, error) {
		return resolvePayload(arg, r, pid)
	})
	if err != nil {
		return err
	}
	fmt.Printf("mmap-stub: ran payload at %012x (rax=%d); rwx region left mapped\n", region, int64(rax))
	return nil
}

// runMmapPayload mmaps a fresh rwx region in the target sized to the payload,
// writes the payload there, runs it to its trailing int3, and restores the
// registers. build is called twice: once at region 0 to size the allocation,
// then at the real region address so absolute pointers are correct.
func (t *tracer) runMmapPayload(pid int, build func(region uint64) ([]byte, error)) (region, rax uint64, err error) {
	probe, err := build(0)
	if err != nil {
		return 0, 0, err
	}
	scratch, err := firstExecRegion(pid)
	if err != nil {
		return 0, 0, err
	}
	region, err = t.remoteMmap(scratch, pageRound(len(probe)))
	if err != nil {
		return 0, 0, err
	}
	payload, err := build(region)
	if err != nil {
		return 0, 0, err
	}
	if _, err = unix.PtracePokeText(t.pid, uintptr(region), payload); err != nil {
		return 0, 0, fmt.Errorf("write payload: %w", err)
	}
	out, err := t.runStub(region)
	if err != nil {
		return 0, 0, fmt.Errorf("run payload: %w", err)
	}
	return region, out.Rax, nil
}

// techCodeCave overwrites the start of the first executable region with the
// chosen payload, hijacks RIP to it, runs to the int3 the payload ends with,
// then restores both the clobbered code and the registers (the c/main.c
// technique). arg selects the payload (see resolvePayload).
func techCodeCave(t *tracer, pid int, arg string) error {
	cave, err := firstExecMapping(pid)
	if err != nil {
		return err
	}
	payload, err := resolvePayload(arg, cave.Start, pid)
	if err != nil {
		return err
	}
	if uint64(len(payload)) > cave.Size() {
		return fmt.Errorf("payload (%d bytes) larger than the exec region (%d bytes) — use mmap-stub for this payload", len(payload), cave.Size())
	}

	backup := make([]byte, len(payload))
	if _, err := unix.PtracePeekText(t.pid, uintptr(cave.Start), backup); err != nil {
		return fmt.Errorf("backup cave: %w", err)
	}
	if _, err := unix.PtracePokeText(t.pid, uintptr(cave.Start), payload); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	out, runErr := t.runStub(cave.Start)
	// Always restore the original code, even if the run failed.
	if _, err := unix.PtracePokeText(t.pid, uintptr(cave.Start), backup); err != nil && runErr == nil {
		return fmt.Errorf("restore cave bytes: %w", err)
	}
	if runErr != nil {
		return fmt.Errorf("run payload: %w", runErr)
	}
	fmt.Printf("code-cave: ran %d-byte payload at exec region %012x (rax=%d); restored original bytes\n",
		len(payload), cave.Start, int64(out.Rax))
	return nil
}

// techDlopen loads a shared object into the target via its libc. It resolves
// __libc_dlopen_mode (or dlopen) in the target's libc, writes the .so path and
// a small call stub into a fresh remote rwx region, then runs
// dlopen(path, RTLD_NOW). The library's constructor runs in-process; the
// library stays mapped after we detach — a persistent agent. arg is the .so path.
func techDlopen(t *tracer, pid int, arg string) error {
	if arg == "" {
		return fmt.Errorf("dlopen needs a .so path: inject --method=dlopen <pid> <agent.so>")
	}
	soPath, err := filepath.Abs(arg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(soPath); err != nil {
		return fmt.Errorf("agent .so: %w", err)
	}

	funcAddr, fname, err := resolveLibcSym(pid, "__libc_dlopen_mode", "dlopen")
	if err != nil {
		return err
	}

	scratch, err := firstExecRegion(pid)
	if err != nil {
		return err
	}
	region, err := t.remoteMmap(scratch, 4096)
	if err != nil {
		return err
	}
	stub := buildDlopenStub(region, funcAddr, soPath)
	if _, err := unix.PtracePokeText(t.pid, uintptr(region), stub); err != nil {
		return fmt.Errorf("write dlopen stub: %w", err)
	}

	// Run the stub. Unlike runStub we must also give it a 16-byte-aligned stack
	// (the ABI requires rsp%16==0 at a `call`), with a gap below the target's
	// rsp so dlopen's frames don't clobber the interrupted frame's red zone.
	saved, err := t.getRegs()
	if err != nil {
		return err
	}
	r := saved
	r.Rip = region
	r.Rax = 0
	r.Orig_rax = ^uint64(0)
	r.Rsp = (saved.Rsp - 512) &^ uint64(0xf)
	if err := t.setRegs(&r); err != nil {
		return err
	}
	if _, err := t.contUntilTrap(); err != nil {
		_ = t.setRegs(&saved)
		return err
	}
	out, err := t.getRegs()
	if err != nil {
		return err
	}
	if err := t.setRegs(&saved); err != nil { // restore
		return fmt.Errorf("restore regs: %w", err)
	}
	if out.Rax == 0 {
		return fmt.Errorf("%s returned NULL — dlopen failed (bad path, wrong arch, or load error)", fname)
	}
	fmt.Printf("dlopen: loaded %s into pid %d via %s → handle %#x\n", soPath, pid, fname, out.Rax)
	return nil
}

// buildDlopenStub assembles "dlopen(pathAddr, RTLD_NOW); int3", with the .so
// path appended (NUL-terminated) at pathAddr = region + len(code).
func buildDlopenStub(region, funcAddr uint64, soPath string) []byte {
	code := []byte{
		0x48, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, // movabs rdi, <pathAddr>   patch [2:10]
		0x48, 0xc7, 0xc6, 0x02, 0, 0, 0, // mov rsi, 2  (RTLD_NOW)
		0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // movabs rax, <funcAddr>   patch [19:27]
		0xff, 0xd0, // call rax
		0xcc, // int3
	}
	binary.LittleEndian.PutUint64(code[2:10], region+uint64(len(code)))
	binary.LittleEndian.PutUint64(code[19:27], funcAddr)
	return append(code, append([]byte(soPath), 0)...)
}

// resolveLibcSym returns the runtime address of the first of names found in the
// target's libc. It locates libc in /proc/<pid>/maps, computes the load bias
// from the mapped base and the ELF's lowest PT_LOAD vaddr, and adds the symbol's
// st_value parsed from libc's symbol tables on disk (via debug/elf).
func resolveLibcSym(pid int, names ...string) (addr uint64, found string, err error) {
	ms, err := procfs.ReadMaps(strconv.Itoa(pid))
	if err != nil {
		return 0, "", err
	}
	var libcPath string
	base := ^uint64(0)
	for _, m := range ms {
		b := pathBase(m.Path)
		if strings.HasPrefix(b, "libc.so") || strings.HasPrefix(b, "libc-") {
			if m.Start < base {
				base = m.Start
			}
			if libcPath == "" {
				libcPath = m.Path
			}
		}
	}
	if libcPath == "" {
		return 0, "", fmt.Errorf("libc not found in pid %d maps", pid)
	}
	f, err := elf.Open(libcPath)
	if err != nil {
		return 0, "", fmt.Errorf("open libc %q: %w", libcPath, err)
	}
	defer f.Close()

	minVaddr := ^uint64(0)
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Vaddr < minVaddr {
			minVaddr = p.Vaddr
		}
	}
	if minVaddr == ^uint64(0) {
		minVaddr = 0
	}
	bias := base - (minVaddr &^ uint64(0xfff))

	// Search both tables: __libc_dlopen_mode (the injection-friendly entry that
	// skips dlopen's caller-link-map lookup) is a LOCAL .symtab symbol, while
	// dlopen is an exported .dynsym one. Either gives a usable st_value.
	var syms []elf.Symbol
	if ds, e := f.DynamicSymbols(); e == nil {
		syms = append(syms, ds...)
	}
	if ss, e := f.Symbols(); e == nil { // .symtab; absent on stripped libc
		syms = append(syms, ss...)
	}
	if len(syms) == 0 {
		return 0, "", fmt.Errorf("no symbols readable in %s (stripped?)", libcPath)
	}
	for _, want := range names {
		for _, s := range syms {
			if s.Name == want && s.Value != 0 {
				return bias + s.Value, want, nil
			}
		}
	}
	return 0, "", fmt.Errorf("none of %v in %s .dynsym", names, libcPath)
}

// pathBase returns the final path element (the file's basename).
func pathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// techProcmemHijack injects WITHOUT ptrace. It overwrites the function named by
// arg in the target's main executable with a self-contained "write(1,msg,len);
// ret" stub, written through /proc/<pid>/mem — which COW-forces past the r-x
// code page's write protection (process_vm_writev could not, it honors perms).
// The target's own next call to that function runs our code and returns cleanly
// (registers are caller-saved). Control flow is captured by the target itself:
// no attach, no SETREGS. arg is the symbol to hijack.
func techProcmemHijack(_ *tracer, pid int, arg string) error {
	if arg == "" {
		return fmt.Errorf("procmem-hijack needs a symbol: inject --method=procmem-hijack <pid> <symbol>")
	}
	addr, name, size, err := resolveModuleSym(pid, "", arg)
	if err != nil {
		return err
	}
	stub := buildWriteRetStub(addr, "hijacked by shelly\n")
	if size != 0 && uint64(len(stub)) > size {
		return fmt.Errorf("stub (%d bytes) larger than %s (%d bytes) — would overrun the next function", len(stub), name, size)
	}
	n, err := writeProcMem(pid, addr, stub)
	if err != nil {
		return fmt.Errorf("write /proc/%d/mem @ %#x: %w", pid, addr, err)
	}
	fmt.Printf("procmem-hijack: patched %s @ %#x in pid %d (%d bytes via /proc/mem, no ptrace) — its next call runs the stub\n",
		name, addr, pid, n)
	return nil
}

// buildWriteRetStub assembles "write(1, msg, len); ret" for x86-64 — a drop-in
// function replacement (ret returns to the caller; rax/rcx/rdx/rsi/rdi/r11 are
// caller-saved so clobbering them is ABI-safe). msg is appended at addr+len(code).
func buildWriteRetStub(addr uint64, msg string) []byte {
	code := []byte{
		0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00, // mov rax, 1   (sys_write)
		0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00, // mov rdi, 1   (stdout)
		0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0, // movabs rsi, <msg addr>   patch [16:24]
		0x48, 0xc7, 0xc2, 0, 0, 0, 0, // mov rdx, <len>          patch [27:31]
		0x0f, 0x05, // syscall
		0xc3, // ret
	}
	binary.LittleEndian.PutUint64(code[16:24], addr+uint64(len(code)))
	binary.LittleEndian.PutUint32(code[27:31], uint32(len(msg)))
	return append(code, msg...)
}

// writeProcMem writes data into process pid's address space at addr via
// /proc/<pid>/mem. Unlike process_vm_writev (which honors page permissions),
// the kernel's /proc/mem write path COW-forces through read-only/executable
// pages, so it can patch code. Requires PTRACE_MODE_ATTACH access (same gate as
// reads). Returns the number of bytes written.
func writeProcMem(pid int, addr uint64, data []byte) (int, error) {
	f, err := os.OpenFile("/proc/"+strconv.Itoa(pid)+"/mem", os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.WriteAt(data, int64(addr))
}

// resolveModuleSym returns the runtime address, matched name, and size of the
// first of names found in a loaded module of process pid. modulePath selects the
// module (empty = the main executable via /proc/<pid>/exe); the load bias comes
// from the module's lowest mapping and its ELF type (PIE/ET_DYN adds the base,
// ET_EXEC is absolute). Reads .dynsym and .symtab (a C binary's own functions
// live in .symtab, so the target must not be stripped).
func resolveModuleSym(pid int, modulePath string, names ...string) (addr uint64, found string, size uint64, err error) {
	if modulePath == "" {
		modulePath, err = os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
		if err != nil {
			return 0, "", 0, fmt.Errorf("readlink exe: %w", err)
		}
	}
	ms, err := procfs.ReadMaps(strconv.Itoa(pid))
	if err != nil {
		return 0, "", 0, err
	}
	base := ^uint64(0)
	for _, m := range ms {
		if m.Path == modulePath && m.Start < base {
			base = m.Start
		}
	}
	if base == ^uint64(0) {
		return 0, "", 0, fmt.Errorf("module %q not mapped in pid %d", modulePath, pid)
	}
	f, err := elf.Open(modulePath)
	if err != nil {
		return 0, "", 0, fmt.Errorf("open %q: %w", modulePath, err)
	}
	defer f.Close()

	var bias uint64
	if f.Type == elf.ET_DYN { // PIE / shared object: relocate by load base
		minVaddr := ^uint64(0)
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Vaddr < minVaddr {
				minVaddr = p.Vaddr
			}
		}
		if minVaddr == ^uint64(0) {
			minVaddr = 0
		}
		bias = base - (minVaddr &^ uint64(0xfff))
	}

	var syms []elf.Symbol
	if ds, e := f.DynamicSymbols(); e == nil {
		syms = append(syms, ds...)
	}
	if ss, e := f.Symbols(); e == nil {
		syms = append(syms, ss...)
	}
	for _, want := range names {
		for _, s := range syms {
			if s.Name == want && s.Value != 0 {
				return bias + s.Value, want, s.Size, nil
			}
		}
	}
	return 0, "", 0, fmt.Errorf("symbol %v not found in %s (stripped?)", names, modulePath)
}

// tracer is an attached ptrace session. Every ptrace operation on it MUST run
// on the same OS thread that attached — the tracer/tracee relationship is
// per-thread — so a session is only ever used inside injectSession, which pins
// the goroutine to its thread for the whole session.
type tracer struct{ pid int }

// injectSession attaches to pid, runs fn against the stopped target, then
// detaches and resumes it, all on one locked OS thread. The target must be
// ptrace-able by the caller (same real UID, or CAP_SYS_PTRACE, with Yama
// ptrace_scope permitting) — i.e. an `R=✓` process in the TUI.
func injectSession(pid int, fn func(*tracer) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := unix.PtraceAttach(pid); err != nil {
		return fmt.Errorf("attach %d: %w", pid, err)
	}
	// PTRACE_ATTACH stops the target with SIGSTOP; reap that stop.
	var ws unix.WaitStatus
	if _, err := unix.Wait4(pid, &ws, 0, nil); err != nil {
		_ = unix.PtraceDetach(pid)
		return fmt.Errorf("wait %d: %w", pid, err)
	}

	ferr := fn(&tracer{pid: pid})

	// Always try to detach so the target keeps running; surface fn's error first.
	if derr := unix.PtraceDetach(pid); derr != nil && ferr == nil {
		return fmt.Errorf("detach %d: %w", pid, derr)
	}
	return ferr
}

func (t *tracer) getRegs() (unix.PtraceRegs, error) {
	var r unix.PtraceRegs
	err := unix.PtraceGetRegs(t.pid, &r)
	return r, err
}

func (t *tracer) setRegs(r *unix.PtraceRegs) error { return unix.PtraceSetRegs(t.pid, r) }

// remoteSyscall executes one syscall in the stopped target. It temporarily
// plants "syscall; int3" at scratch (an executable address — POKETEXT bypasses
// W^X), points RIP there with the given args, runs to the int3, reads the
// return value, then restores the clobbered bytes and the original registers.
// Single-threaded targets only (PTRACE_ATTACH stops one thread).
func (t *tracer) remoteSyscall(scratch, nr, a1, a2, a3, a4, a5, a6 uint64) (uint64, error) {
	saved, err := t.getRegs()
	if err != nil {
		return 0, err
	}
	var backup [3]byte // 0f 05 cc
	if _, err := unix.PtracePeekText(t.pid, uintptr(scratch), backup[:]); err != nil {
		return 0, fmt.Errorf("backup scratch: %w", err)
	}
	if _, err := unix.PtracePokeText(t.pid, uintptr(scratch), []byte{0x0f, 0x05, 0xcc}); err != nil {
		return 0, fmt.Errorf("plant stub: %w", err)
	}

	r := saved
	r.Rip = scratch
	r.Rax = nr
	r.Rdi, r.Rsi, r.Rdx, r.R10, r.R8, r.R9 = a1, a2, a3, a4, a5, a6
	if err := t.setRegs(&r); err != nil {
		return 0, err
	}
	if _, err := t.contUntilTrap(); err != nil {
		return 0, err
	}
	out, err := t.getRegs()
	if err != nil {
		return 0, err
	}
	ret := out.Rax

	// Restore: original bytes, then original registers.
	_, _ = unix.PtracePokeText(t.pid, uintptr(scratch), backup[:])
	if err := t.setRegs(&saved); err != nil {
		return ret, fmt.Errorf("restore regs: %w", err)
	}
	return ret, nil
}

// remoteMmap calls mmap(NULL, size, RWX, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) in
// the target and returns the new region's address.
func (t *tracer) remoteMmap(scratch uint64, size int) (uint64, error) {
	const (
		sysMmap   = 9
		protRWX   = 0x7  // PROT_READ|WRITE|EXEC
		mapPrivAn = 0x22 // MAP_PRIVATE|MAP_ANONYMOUS
	)
	ret, err := t.remoteSyscall(scratch, sysMmap, 0, uint64(size), protRWX, mapPrivAn, ^uint64(0), 0)
	if err != nil {
		return 0, err
	}
	if ret >= ^uint64(0)-4095 { // mmap returns -errno in the top page on failure
		return 0, fmt.Errorf("mmap failed: errno %d", -int64(ret))
	}
	return ret, nil
}

// firstExecRegion returns the start of the target's first readable+executable
// mapping, used as scratch space for the remote-syscall stub.
func firstExecRegion(pid int) (uint64, error) {
	m, err := firstExecMapping(pid)
	if err != nil {
		return 0, err
	}
	return m.Start, nil
}

// firstExecMapping returns the first readable, executable mapping of pid (used
// as the code cave and as scratch space for planting syscall stubs).
func firstExecMapping(pid int) (procfs.Mapping, error) {
	ms, err := procfs.ReadMaps(strconv.Itoa(pid))
	if err != nil {
		return procfs.Mapping{}, err
	}
	for _, m := range ms {
		if m.Executable() && m.Readable() {
			return m, nil
		}
	}
	return procfs.Mapping{}, fmt.Errorf("no executable region in pid %d", pid)
}

// MmapTestCmd implements `shelly mmaptest <pid>`: verifies the remote-syscall
// primitive by allocating an rwx region in the target via a remote mmap.
func MmapTestCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: shelly mmaptest <pid>")
		os.Exit(2)
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "shelly: bad pid:", args[0])
		os.Exit(2)
	}
	err = injectSession(pid, func(t *tracer) error {
		scratch, err := firstExecRegion(pid)
		if err != nil {
			return err
		}
		addr, err := t.remoteMmap(scratch, 4096)
		if err != nil {
			return err
		}
		fmt.Printf("remote mmap in pid %d → rwx region at %012x (4096 bytes)\n", pid, addr)
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "shelly:", err)
		os.Exit(1)
	}
}

// probe attaches to pid, reports a few registers, and detaches without
// disturbing it — a harness check that the ptrace session round-trips cleanly.
func probe(pid int) error {
	return injectSession(pid, func(t *tracer) error {
		r, err := t.getRegs()
		if err != nil {
			return fmt.Errorf("getregs: %w", err)
		}
		fmt.Printf("pid %d stopped:\n", pid)
		fmt.Printf("  rip=%016x  rsp=%016x  rbp=%016x\n", r.Rip, r.Rsp, r.Rbp)
		fmt.Printf("  rax=%016x  rdi=%016x  rsi=%016x\n", r.Rax, r.Rdi, r.Rsi)
		return nil
	})
}

// ProbeCmd implements `shelly probe <pid>`.
func ProbeCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: shelly probe <pid>")
		os.Exit(2)
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "shelly: bad pid:", args[0])
		os.Exit(2)
	}
	if err := probe(pid); err != nil {
		fmt.Fprintln(os.Stderr, "shelly:", err)
		os.Exit(1)
	}
}
