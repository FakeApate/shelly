# shelly — ptrace-free /proc survey + shellcode inject, plus its C drone agents.
# All build outputs go into build/ (git-ignored).
#
#   make           build the shelly binary and both agents (.so)
#   make shelly    build just the Go binary       -> build/shelly
#   make agents    build the .so drone agents      -> build/agent.so, build/takeover.so
#   make takeover-cli  build the standalone takeover demo -> build/takeover
#   make test      go test ./...
#   make clean     remove the build/ directory

CC      ?= gcc
GO      ?= go
CFLAGS  ?= -O2
SOFLAGS := -shared -fPIC -pthread

BUILD   := build
AGENTS  := $(BUILD)/agent.so $(BUILD)/takeover.so

.PHONY: all shelly agents takeover-cli test clean

all: shelly agents

shelly: | $(BUILD)
	$(GO) build -o $(BUILD)/shelly ./cmd/shelly

agents: $(AGENTS)

$(BUILD)/%.so: agents/%.c | $(BUILD)
	$(CC) $(SOFLAGS) $(CFLAGS) -o $@ $<

# Standalone build of the joke drone: draws frames to its own stdout.
takeover-cli: agents/takeover.c | $(BUILD)
	$(CC) -DTAKEOVER_MAIN $(CFLAGS) -o $(BUILD)/takeover $<

$(BUILD):
	mkdir -p $(BUILD)

test:
	$(GO) test ./...

clean:
	rm -rf $(BUILD)
