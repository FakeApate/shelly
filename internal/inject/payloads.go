package inject

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// payloadSpec is a named, selectable shellcode payload for the run-and-restore
// techniques (code-cave, mmap-stub). build returns position-independent x86-64
// machine code that ends in int3 (0xcc) so injectSession can trap, restore the
// target's registers/bytes, and let it keep running. region is the absolute
// address the bytes will live at (needed to bake in absolute pointers); pid is
// the target (notify payloads read its environ); text is the optional argument.
type payloadSpec struct {
	name    string
	desc    string
	argHint string // label for the optional text argument
	build   func(region uint64, pid int, text string) ([]byte, error)
}

// Name, Desc and ArgHint expose a payload's display metadata to callers outside
// this package (the TUI's payload picker).
func (p payloadSpec) Name() string    { return p.name }
func (p payloadSpec) Desc() string    { return p.desc }
func (p payloadSpec) ArgHint() string { return p.argHint }

var Payloads = []payloadSpec{
	{"stdout", "write a message to the target's own stdout, then int3", "message", buildStdoutPayload},
	{"notify", "desktop popup via fork+execve(/bin/sh -c notify-send …)", "notification text", buildNotifyShPayload},
	{"notify-direct", "desktop popup via fork+execve(notify-send …) directly, no shell", "notification text", buildNotifyExecPayload},
}

func findPayload(name string) *payloadSpec {
	for i := range Payloads {
		if Payloads[i].name == name {
			return &Payloads[i]
		}
	}
	return nil
}

// resolvePayload turns an inject argument into raw x86-64 shellcode. Forms:
//
//	""              default payload (stdout marker)
//	"name"          a built-in payload (see payloads / --list-payloads)
//	"name:text"     a built-in payload with custom text
//	"/path/to.bin"  a custom shellcode file, used verbatim (must end in int3)
//
// region is the absolute address the bytes will be loaded at (built-ins bake in
// absolute pointers); pid is the target.
func resolvePayload(arg string, region uint64, pid int) ([]byte, error) {
	if arg == "" {
		return buildStdoutPayload(region, pid, "")
	}
	name, text, hasColon := strings.Cut(arg, ":")
	if spec := findPayload(name); spec != nil {
		if !hasColon {
			text = ""
		}
		return spec.build(region, pid, text)
	}
	data, err := os.ReadFile(arg)
	if err != nil {
		return nil, fmt.Errorf("payload %q: not a built-in (try --list-payloads) and not a readable file: %w", arg, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("custom payload %q is empty", arg)
	}
	if data[len(data)-1] != 0xcc {
		fmt.Fprintln(os.Stderr, "warning: custom payload does not end in int3 (0xcc); it may not trap and could hang the target")
	}
	return data, nil
}

// buildStdoutPayload assembles "write(1, msg, len); int3", message appended.
func buildStdoutPayload(region uint64, _ int, text string) ([]byte, error) {
	if text == "" {
		text = "shelly was here"
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	code := []byte{
		0x48, 0xc7, 0xc0, 0x01, 0, 0, 0, // mov rax,1   (sys_write)
		0x48, 0xc7, 0xc7, 0x01, 0, 0, 0, // mov rdi,1   (stdout)
		0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0, // movabs rsi,<msg>   patch [16:24]
		0x48, 0xc7, 0xc2, 0, 0, 0, 0, // mov rdx,<len>      patch [27:31]
		0x0f, 0x05, // syscall
		0xcc, // int3
	}
	binary.LittleEndian.PutUint64(code[16:24], region+uint64(len(code)))
	binary.LittleEndian.PutUint32(code[27:31], uint32(len(text)))
	return append(code, text...), nil
}

// notifyEnvKeys are the environment variables a desktop notification needs to
// reach the user's session (D-Bus, display, runtime dir) plus PATH for the shell
// variant. Reconstructing only these from the target keeps the payload small.
var notifyEnvKeys = []string{
	"DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY",
	"XDG_RUNTIME_DIR", "XAUTHORITY", "HOME", "PATH",
}

// buildNotifyShPayload fires a desktop notification by exec'ing a shell that
// runs notify-send, inheriting the target's session env (so the popup lands on
// the user's desktop). Best-effort: a headless target just fails to connect.
func buildNotifyShPayload(region uint64, pid int, text string) ([]byte, error) {
	if text == "" {
		text = "injected via shellcode"
	}
	env, err := readEnvFiltered(pid, notifyEnvKeys)
	if err != nil {
		return nil, err
	}
	cmd := "notify-send 'shelly' " + shellSingleQuote(text)
	return buildExecPayload(region, "/bin/sh", []string{"sh", "-c", cmd}, env)
}

// buildNotifyExecPayload fires the same notification by exec'ing notify-send
// directly at its absolute path (resolved on this host) — no shell, no PATH
// lookup, no quoting.
func buildNotifyExecPayload(region uint64, pid int, text string) ([]byte, error) {
	if text == "" {
		text = "injected via shellcode"
	}
	path, err := exec.LookPath("notify-send")
	if err != nil {
		return nil, fmt.Errorf("notify-send not found in PATH: %w", err)
	}
	env, err := readEnvFiltered(pid, notifyEnvKeys)
	if err != nil {
		return nil, err
	}
	return buildExecPayload(region, path, []string{"notify-send", "shelly", text}, env)
}

// buildExecPayload assembles position-independent shellcode that double-fork()s
// and, in the grandchild, execve(path, argv, envp); the original (target) thread
// ends in int3 so the run-and-restore harness recovers it.
//
// The double fork decouples the long-running exec'd process from the target:
// child1 forks the grandchild then exits immediately, so the grandchild
// reparents to init / the subreaper (which reaps it), not the target. The target
// (parent) wait4()s child1 before its int3 — the canonical double fork — so no
// zombie is left behind. child1 always exits, so the wait never blocks for long.
//
// argv/envp pointer arrays and all strings are laid out after the code with
// absolute (region-relative) addresses baked in. env entries are KEY=VALUE bytes.
func buildExecPayload(region uint64, path string, argv []string, env [][]byte) ([]byte, error) {
	code := []byte{
		0x48, 0xc7, 0xc0, 0x39, 0x00, 0x00, 0x00, // 0   mov rax,57 (fork #1)
		0x0f, 0x05, //                                 7   syscall
		0x48, 0x85, 0xc0, //                           9   test rax,rax
		0x75, 0x50, //                                 12  jnz parent (+80 -> @94)
		0x48, 0xc7, 0xc0, 0x39, 0x00, 0x00, 0x00, //  14  mov rax,57 (fork #2)  [child1]
		0x0f, 0x05, //                                 21  syscall
		0x48, 0x85, 0xc0, //                           23  test rax,rax
		0x75, 0x37, //                                 26  jnz child1_exit (+55 -> @83)
		0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00, //  28  mov rax,59 (execve)  [grandchild]
		0x48, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, //         35  movabs rdi,<path>   patch [37:45]
		0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0, //         45  movabs rsi,<argv>   patch [47:55]
		0x48, 0xba, 0, 0, 0, 0, 0, 0, 0, 0, //         55  movabs rdx,<envp>   patch [57:65]
		0x0f, 0x05, //                                 65  syscall
		0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, //  67  mov rax,60 (exit) — execve failed
		0x48, 0xc7, 0xc7, 0x7f, 0x00, 0x00, 0x00, //  74  mov rdi,127
		0x0f, 0x05, //                                 81  syscall
		0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, //  83  child1_exit: mov rax,60 (exit)
		0x31, 0xff, //                                 90  xor edi,edi
		0x0f, 0x05, //                                 92  syscall
		0x48, 0x89, 0xc7, //                           94  parent: mov rdi,rax (child1 pid)
		0x48, 0xc7, 0xc0, 0x3d, 0x00, 0x00, 0x00, //  97  mov rax,61 (wait4)
		0x31, 0xf6, //                                 104 xor esi,esi  (status=NULL)
		0x31, 0xd2, //                                 106 xor edx,edx  (options=0)
		0x45, 0x31, 0xd2, //                           108 xor r10d,r10d (rusage=NULL)
		0x0f, 0x05, //                                 111 syscall (reap child1)
		0xcc, //                                       113 int3
	}
	buf := append([]byte{}, code...)
	argvOff := len(buf)
	buf = append(buf, make([]byte, (len(argv)+1)*8)...)
	envpOff := len(buf)
	buf = append(buf, make([]byte, (len(env)+1)*8)...)

	put := func(s []byte) uint64 { // append a NUL-terminated blob, return its addr
		off := len(buf)
		buf = append(buf, s...)
		buf = append(buf, 0)
		return region + uint64(off)
	}
	pathAddr := put([]byte(path))
	argvAddr := make([]uint64, len(argv))
	for i, a := range argv {
		argvAddr[i] = put([]byte(a))
	}
	envAddr := make([]uint64, len(env))
	for i, e := range env {
		envAddr[i] = put(e)
	}
	for i, a := range argvAddr { // fill argv[] (trailing slot stays NULL)
		binary.LittleEndian.PutUint64(buf[argvOff+i*8:], a)
	}
	for i, a := range envAddr { // fill envp[] (trailing slot stays NULL)
		binary.LittleEndian.PutUint64(buf[envpOff+i*8:], a)
	}
	binary.LittleEndian.PutUint64(buf[37:45], pathAddr)
	binary.LittleEndian.PutUint64(buf[47:55], region+uint64(argvOff))
	binary.LittleEndian.PutUint64(buf[57:65], region+uint64(envpOff))
	return buf, nil
}

// readEnvFiltered returns the target's environment entries (KEY=VALUE) whose key
// is in keep, read from /proc/<pid>/environ (NUL-separated). Requires
// PTRACE_MODE_ATTACH access to the target.
func readEnvFiltered(pid int, keep []string) ([][]byte, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return nil, fmt.Errorf("read environ: %w", err)
	}
	want := make(map[string]bool, len(keep))
	for _, k := range keep {
		want[k] = true
	}
	var env [][]byte
	for _, e := range bytes.Split(data, []byte{0}) {
		if len(e) == 0 {
			continue
		}
		if k, _, ok := bytes.Cut(e, []byte{'='}); ok && want[string(k)] {
			env = append(env, e)
		}
	}
	return env, nil
}

// shellSingleQuote wraps s in single quotes for /bin/sh, escaping embedded quotes.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// pageRound rounds n up to a whole number of 4 KiB pages (minimum one page).
func pageRound(n int) int {
	const pg = 4096
	if n <= pg {
		return pg
	}
	return (n + pg - 1) / pg * pg
}
