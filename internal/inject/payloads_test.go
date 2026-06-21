package inject

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBuildStdoutPayload(t *testing.T) {
	p, err := buildStdoutPayload(0x1000, 0, "hi")
	if err != nil {
		t.Fatal(err)
	}
	// Trailing message is "hi\n"; the int3 sits just before it.
	if got := string(p[len(p)-3:]); got != "hi\n" {
		t.Fatalf("message tail = %q, want %q", got, "hi\n")
	}
	if p[len(p)-4] != 0xcc {
		t.Fatalf("byte before message = %#x, want int3 0xcc", p[len(p)-4])
	}
}

func TestBuildExecPayloadLayout(t *testing.T) {
	p, err := buildExecPayload(0x4000, "/bin/sh", []string{"sh", "-c", "true"}, [][]byte{[]byte("PATH=/bin")})
	if err != nil {
		t.Fatal(err)
	}
	if p[0] != 0x48 || p[3] != 0x39 { // mov rax,57 (fork #1)
		t.Fatalf("does not start with fork syscall setup")
	}
	if p[14] != 0x48 || p[17] != 0x39 { // mov rax,57 (fork #2 — double fork)
		t.Fatalf("missing second fork (double-fork)")
	}
	if p[100] != 0x3d { // mov rax,61 (wait4) — parent reaps child1
		t.Fatalf("byte 100 = %#x, want wait4 immediate 0x3d", p[100])
	}
	if p[113] != 0xcc { // parent int3 at fixed offset
		t.Fatalf("byte 113 = %#x, want int3 0xcc", p[113])
	}
}

func TestResolvePayload(t *testing.T) {
	// Built-in by name.
	if _, err := resolvePayload("stdout", 0x1000, os.Getpid()); err != nil {
		t.Fatalf("stdout: %v", err)
	}
	// Built-in with text.
	p, err := resolvePayload("stdout:yo", 0x1000, os.Getpid())
	if err != nil {
		t.Fatalf("stdout:yo: %v", err)
	}
	if string(p[len(p)-3:]) != "yo\n" {
		t.Fatalf("custom text not applied: %q", string(p[len(p)-3:]))
	}
	// Custom file.
	f := t.TempDir() + "/c.bin"
	os.WriteFile(f, []byte{0x90, 0xcc}, 0o644)
	if got, _ := resolvePayload(f, 0x1000, os.Getpid()); len(got) != 2 {
		t.Fatalf("custom file payload not loaded verbatim")
	}
	// Unknown name that isn't a file.
	if _, err := resolvePayload("nope-not-real", 0x1000, os.Getpid()); err == nil {
		t.Fatalf("expected error for unknown payload")
	}
}

// TestExecPayloadLive proves the fork+execve machinery end-to-end without a
// display: it injects a payload that execve's `/bin/sh -c 'touch <file>'` into a
// live victim via the mmap-stub path and checks the file appears. This is the
// same machinery the notify payloads use (only the argv/path differ).
func TestExecPayloadLive(t *testing.T) {
	marker := t.TempDir() + "/exec-ran"
	victim := exec.Command("sleep", "5")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	defer victim.Process.Kill()
	pid := victim.Process.Pid
	time.Sleep(150 * time.Millisecond)

	env, err := readEnvFiltered(pid, []string{"PATH"})
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	err = injectSession(pid, func(tr *tracer) error {
		_, _, e := tr.runMmapPayload(pid, func(region uint64) ([]byte, error) {
			return buildExecPayload(region, "/bin/sh",
				[]string{"sh", "-c", "touch " + marker}, env)
		})
		return e
	})
	if err != nil {
		t.Fatalf("inject: %v", err)
	}

	// The child runs asynchronously after we detach; wait for the marker.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker file not created — execve did not run: %v", err)
	}
	// Victim must have survived the run-and-restore.
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("victim died: %v", err)
	}
}

// TestExecPayloadDoubleForkReparents proves the double fork decouples the exec'd
// process from the target: the grandchild records its own PPID after a short
// delay (enough for child1 to exit), and it must NOT be the target — it has
// reparented to init / a subreaper.
func TestExecPayloadDoubleForkReparents(t *testing.T) {
	marker := t.TempDir() + "/ppid"
	victim := exec.Command("sleep", "5")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	defer victim.Process.Kill()
	pid := victim.Process.Pid
	time.Sleep(150 * time.Millisecond)

	env, err := readEnvFiltered(pid, []string{"PATH"})
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	cmd := "sleep 0.4; printf %s \"$PPID\" > " + marker
	err = injectSession(pid, func(tr *tracer) error {
		_, _, e := tr.runMmapPayload(pid, func(region uint64) ([]byte, error) {
			return buildExecPayload(region, "/bin/sh", []string{"sh", "-c", cmd}, env)
		})
		return e
	})
	if err != nil {
		t.Fatalf("inject: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	var got []byte
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(marker); err == nil && len(b) > 0 {
			got = b
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(got) == 0 {
		t.Fatalf("grandchild never recorded its PPID")
	}
	if string(got) == strconv.Itoa(pid) {
		t.Fatalf("grandchild PPID = %s (the target) — it did NOT reparent; double fork ineffective", got)
	}
	t.Logf("grandchild reparented to PPID %s (target was %d)", got, pid)
}
