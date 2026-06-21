// shelly drone agent — a resident, in-process agent. Loaded into a target via
//   shelly inject --method=dlopen <pid> agent.so
// dlopen runs the constructor in-process; it spawns a detached background thread
// that listens on a unix socket at /tmp/shelly-<pid>.sock and answers commands
// from `shelly agent <pid> …`. Because it runs *inside* the target it can read
// memory directly (the payoff over the external /proc path).
//
//   gcc -shared -fPIC -O2 -pthread -o agent.so agent.c
//
// Protocol (one request/response per connection, then close):
//   request:  "<verb> [args]\n"
//   response: "ok [payload]\n"  or  "err <reason>\n"
//   verbs:    ping                 -> ok pong
//             peek <hexaddr> <len> -> ok <hex bytes>   (len 1..MAX_PEEK)
//             call <sym> [args]    -> ok <ret-dec> <ret-hex>
//                 args are ints (0x.. or dec) passed in SysV registers; a
//                 "s:<text>" arg passes a pointer to that string. Up to 6 args,
//                 integer/pointer only. Wrong arity/types can crash the target.
//             list                 -> ok <module base>… (loaded objects)
//             help                 -> ok <command usage…>
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>

#define MAX_PEEK 4096

// safe_read copies len bytes from addr within our own address space without
// crashing on an unmapped page — process_vm_readv returns -1/EFAULT instead of
// faulting like a plain memcpy would.
static ssize_t safe_read(void *dst, const void *addr, size_t len) {
	struct iovec local = {dst, len};
	struct iovec remote = {(void *)addr, len};
	return process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
}

// list_cb prints one "<module> 0x<base>" line per loaded object to the fd in data.
static int list_cb(struct dl_phdr_info *info, size_t size, void *data) {
	(void)size;
	int c = *(int *)data;
	const char *name = (info->dlpi_name && info->dlpi_name[0]) ? info->dlpi_name : "(main)";
	dprintf(c, "%s 0x%lx\n", name, (unsigned long)info->dlpi_addr);
	return 0;
}

static void handle(int c) {
	char buf[256];
	ssize_t n = read(c, buf, sizeof buf - 1);
	if (n <= 0)
		return;
	buf[n] = 0;

	if (strncmp(buf, "ping", 4) == 0) {
		dprintf(c, "ok pong\n");
		return;
	}

	if (strncmp(buf, "list", 4) == 0) {
		dprintf(c, "ok "); // first module line follows on this line
		dl_iterate_phdr(list_cb, &c);
		return;
	}

	if (strncmp(buf, "help", 4) == 0) {
		dprintf(c,
		        "ok ping — liveness check\n"
		        "peek <hexaddr> <len> — read target memory (in-process)\n"
		        "call <sym> [args] — call a function; args are ints or s:<str>, <=6\n"
		        "list — loaded modules and their base addresses\n"
		        "help — this message\n"
		        "cls — clear the console (client-side)\n");
		return;
	}

	unsigned long addr, len;
	if (sscanf(buf, "peek %lx %lu", &addr, &len) == 2) {
		if (len == 0 || len > MAX_PEEK) {
			dprintf(c, "err bad len (1..%d)\n", MAX_PEEK);
			return;
		}
		unsigned char *raw = malloc(len);
		char *hex = malloc(len * 2 + 1);
		if (!raw || !hex) {
			dprintf(c, "err oom\n");
			free(raw);
			free(hex);
			return;
		}
		ssize_t got = safe_read(raw, (void *)addr, len);
		if (got <= 0) {
			dprintf(c, "err unreadable\n");
		} else {
			static const char H[] = "0123456789abcdef";
			for (ssize_t i = 0; i < got; i++) {
				hex[i * 2] = H[raw[i] >> 4];
				hex[i * 2 + 1] = H[raw[i] & 0xf];
			}
			hex[got * 2] = 0;
			dprintf(c, "ok %s\n", hex);
		}
		free(raw);
		free(hex);
		return;
	}

	if (strncmp(buf, "call ", 5) == 0) {
		char *save = NULL;
		char *tok = strtok_r(buf + 5, " \t\r\n", &save);
		if (!tok) {
			dprintf(c, "err usage: call <sym> [args]\n");
			return;
		}
		void *fn = dlsym(RTLD_DEFAULT, tok);
		if (!fn) {
			dprintf(c, "err symbol not found: %s\n", tok);
			return;
		}
		long a[6] = {0, 0, 0, 0, 0, 0};
		for (int i = 0; i < 6 && (tok = strtok_r(NULL, " \t\r\n", &save)); i++) {
			if (tok[0] == 's' && tok[1] == ':')
				a[i] = (long)(intptr_t)strdup(tok + 2); // single token, no spaces
			else
				a[i] = strtol(tok, NULL, 0); // base 0: 0x.. hex or decimal
		}
		typedef long (*fn6)(long, long, long, long, long, long);
		long r = ((fn6)fn)(a[0], a[1], a[2], a[3], a[4], a[5]);
		dprintf(c, "ok %ld 0x%lx\n", r, (unsigned long)r);
		return;
	}

	dprintf(c, "err unknown command\n");
}

static void *agent_loop(void *arg) {
	(void)arg;
	char path[108];
	snprintf(path, sizeof path, "/tmp/shelly-%d.sock", getpid());

	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s < 0)
		return NULL;
	struct sockaddr_un sa = {0};
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
	unlink(path); // clear any stale socket from a prior load
	if (bind(s, (struct sockaddr *)&sa, sizeof sa) < 0) {
		close(s);
		return NULL;
	}
	chmod(path, 0600); // owner-only
	if (listen(s, 4) < 0) {
		close(s);
		return NULL;
	}
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		handle(c);
		close(c);
	}
	return NULL;
}

__attribute__((constructor)) static void drone_init(void) {
	FILE *f = fopen("/tmp/shelly-drone.txt", "a");
	if (f) {
		fprintf(f, "agent online in pid %d → /tmp/shelly-%d.sock\n", getpid(), getpid());
		fclose(f);
	}
	pthread_t tid;
	if (pthread_create(&tid, NULL, agent_loop, NULL) == 0)
		pthread_detach(tid);
}
