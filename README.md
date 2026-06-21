# shelly

A Linux x86-64 process-survey and shellcode-injection tool. `shelly` reads `/proc`
to map out which processes you can reach (namespaces, capabilities, ptrace
reachability), then injects code into a chosen target via several techniques. It
ships with two C "drone" agents that can be loaded into a target.

> Vibe coded to compare injection methods, if you need something reliable I
> suggest checking out [PINCE](https://github.com/korcankaraokcu/PINCE).

> Educational / authorized-testing tool. Only use it against processes you own or
> are explicitly authorized to instrument.

![shelly's process survey view](assets/00_view_main.svg)

*The survey view: every reachable process with its namespace, capability, maps,
and ptrace-reachability columns. Piped, the same data prints as a plain table.*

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

### A tour of the TUI

Press `enter` on a process to open it in a tab — status, credentials, seccomp,
and its memory-map regions (cycle the filter with `p`: all → writable →
executable → rwx).

![process detail tab with memory maps](assets/01_view_process.svg)

Open a region's memory, then press `d` to flip between x86-64 disassembly…

![region disassembly view](assets/02_view_disasm.svg)

…and a raw hex dump.

![region hex view](assets/03_view_hex.svg)

Press `i` to inject — pick a technique (the ptrace-based ones, or the no-ptrace
`procmem-hijack`)…

![inject technique picker](assets/04_view_inject_menu.svg)

…then confirm the target, technique, and argument before anything touches the
live process.

![inject confirmation screen](assets/05_view_inject_method.svg)

With a resident agent loaded, press `a` for the agent console — `ping` / `peek`
/ `call` / `list`, all run in-process.

![agent console](assets/06_view_agent.svg)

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
