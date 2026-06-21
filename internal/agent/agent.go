package agent

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"codeberg.org/happyduck/shelly/internal/memview"
)

// AgentSocket is the unix-socket path a resident agent listens on in pid.
func AgentSocket(pid string) string { return "/tmp/shelly-" + pid + ".sock" }

// HasAgent reports whether a resident agent socket exists for pid.
func HasAgent(pid string) bool {
	_, err := os.Stat(AgentSocket(pid))
	return err == nil
}

// AgentRoundtrip sends one command line to the agent in pid and returns its
// trimmed reply ("ok …" / "err …"). One request/response per connection.
func AgentRoundtrip(pid, cmd string) (string, error) {
	conn, err := net.DialTimeout("unix", AgentSocket(pid), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(cmd + "\n")); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\n"), nil
}

// AgentCmd talks to a resident shelly agent (loaded into the target via
// `inject --method=dlopen <pid> build/agent.so`):
//
//	shelly agent <pid> <command...>
//	  ping                 -> pong
//	  peek <hexaddr> <len> -> hex dump of the target's memory (read in-process)
//	  call <sym> [args...] -> call sym in-process; args are ints or s:<string>
func AgentCmd(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: shelly agent <pid> <command...>")
		fmt.Fprintln(os.Stderr, "  commands: ping | peek <hexaddr> <len> | call <sym> [args...]")
		os.Exit(2)
	}
	pid, verb := args[0], args[1]

	reply, err := AgentRoundtrip(pid, strings.Join(args[1:], " "))
	if err != nil {
		fmt.Fprintf(os.Stderr, "shelly: no agent on pid %s (%s) — inject one with: shelly inject --method=dlopen %s build/agent.so\n", pid, AgentSocket(pid), pid)
		os.Exit(1)
	}
	status, payload, _ := strings.Cut(reply, " ")
	if status != "ok" {
		fmt.Fprintln(os.Stderr, "agent error:", payload)
		os.Exit(1)
	}

	switch verb {
	case "peek":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: shelly agent <pid> peek <hexaddr> <len>")
			os.Exit(2)
		}
		fmt.Println(FormatPeek(args[2], payload))
	case "call":
		// payload = "<dec> <hex>"
		dec, hexv, _ := strings.Cut(payload, " ")
		fmt.Printf("returned %s (%s)\n", dec, hexv)
	default:
		fmt.Println(payload)
	}
}

// FormatPeek decodes the agent's hex reply and renders it as a hex dump labelled
// at the requested address. Returns an error string on bad input.
func FormatPeek(addrArg, hexPayload string) string {
	data, err := hex.DecodeString(hexPayload)
	if err != nil {
		return "bad hex reply: " + err.Error()
	}
	addr, _ := strconv.ParseUint(strings.TrimPrefix(addrArg, "0x"), 16, 64)
	valid := make([]bool, len(data))
	for i := range valid {
		valid[i] = true
	}
	return memview.HexDump(addr, data, valid, (len(data)+15)/16)
}
