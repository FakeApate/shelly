# shelly

A Linux x86-64 process-survey and shellcode-injection tool. `shelly` reads `/proc`
to map out which processes you can reach (namespaces, capabilities, ptrace
reachability), then injects code into a chosen target via several techniques. It
ships with two C "drone" agents that can be loaded into a target.

> Educational / authorized-testing tool. Only use it against processes you own or
> are explicitly authorized to instrument.

## Layout

Module `codeberg.org/happyduck/shelly`, split into a thin command and focused
internal packages:

```
shelly/
  cmd/shelly/       main: CLI dispatch + the piped survey table
  internal/
    procfs/         /proc parsers (stat, status, caps, namespaces, maps, yama)
                    + process collection and ptrace-reachability helpers
    inject/         ptrace injection techniques and shellcode payloads
    agent/          client for a resident drone (the `agent` subcommand)
    memview/        read-only process-memory hex/disassembly views
    tui/            the Bubble Tea terminal UI
  agents/
    agent.c         resident drone: unix socket at /tmp/shelly-<pid>.sock
                    answering ping / peek / call / list
    takeover.c      joke drone: takes over the target's stdout with a skull
                    animation (also builds standalone)
  Makefile
  build/            all build outputs land here (git-ignored)
```

## Build

```sh
make            # build/shelly + build/agent.so + build/takeover.so
make shelly     # just the Go binary  -> build/shelly
make agents     # just the .so agents -> build/agent.so, build/takeover.so
make test       # go test ./...
make clean      # remove build/
```

Requires a Go toolchain and `gcc`. Every artifact is written under `build/`.

## Usage

Run with no arguments to survey processes — a TUI on a real terminal, or a plain
table when piped:

```sh
./build/shelly
```

Subcommands:

```sh
./build/shelly probe <pid>             # inspect a target's maps / probe regions
./build/shelly mmaptest <pid>          # exercise remote mmap against a target
./build/shelly inject --list           # list injection techniques
./build/shelly inject --list-payloads  # list built-in shellcode payloads
./build/shelly inject --method=<name> <pid> [arg]
./build/shelly agent <pid> <command…>  # talk to a resident agent drone
```

### Injection techniques (`inject --method=`)

| Method           | What it does                                                         |
|------------------|---------------------------------------------------------------------|
| `mmap-stub`      | remote-mmap an rwx region, run a shellcode payload, then restore     |
| `code-cave`      | overwrite the first exec region, hijack RIP, run payload, restore    |
| `dlopen`         | load a `.so` agent into the target via `__libc_dlopen_mode`          |
| `procmem-hijack` | **no ptrace**: patch a function via `/proc/<pid>/mem`; the target's own call runs it |

Built-in payloads (for `mmap-stub` / `code-cave`): `stdout`, `notify`,
`notify-direct`. Pass as `name` or `name:text`, or give a path to a custom `.bin`
(must end in `int3`).

### Examples

```sh
# Pop a desktop notification in a target via a restored code-cave run:
./build/shelly inject --method=code-cave <pid> notify:"hello from shelly"

# Load the resident agent, then query it:
./build/shelly inject --method=dlopen <pid> build/agent.so
./build/shelly agent <pid> ping                  # -> pong
./build/shelly agent <pid> peek 0x7f... 64       # hex dump target memory in-process
./build/shelly agent <pid> call <symbol> [args]  # call a symbol in-process

# Take over the target's stdout:
./build/shelly inject --method=dlopen <pid> build/takeover.so
```
