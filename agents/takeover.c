// Loaded into a target via
//   shelly inject --method=dlopen <pid> takeover.so
// it spawns a detached thread that takes over the target's stdout with a looping
// skull animation.
//
//   build:  gcc -shared -fPIC -O2 -pthread -o takeover.so takeover.c
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define ROWS 24
#define FRAME_MS 150

static const char *frame0[ROWS] = {
     "                                    %%%%%%%%                                    ",
     "                                 %%%%%%%%%%%%%%                                 ",
     "                               %%%%%%%%%%%%%%%%%%                               ",
     "                              %%%%%%%%%%%%%%%%%%%%M                             ",
     "                             %%%%%%%%%%%%%%%%%%%%%%W                            ",
     "                             %%%%%%%%%%%%%%%%%%%%%%W                            ",
     "                             %%%%%%%%%%%%%%%%%%%%%%%                            ",
     "                            % %%%%%%%%%%%%%%%%%%% %%                            ",
     "                            % %%%%%%%%%%%%%%%%%%% %%                            ",
     "                            %% %%%%%%%%%%%%%%%%%% %W                            ",
    "                             % %      %%%%      % %                             ",
    "                              %%      %%%%      %%                              ",
    "                              %%      %%%%      %%                              ",
    "                              %%r    %%  %%c  r%%%                              ",
    "                               %%%%%%%    %%%%%%%                               ",
    "                                %%%%%%     %%%%                                 ",
    "                                  %%%%  %  %%%                                  ",
    "                                    %%%%%%%%                                    ",
    "                               %                %                               ",
    "                               %%%            ;%%                               ",
    "                               ;%%0  %,% % :;#%%;                               ",
    "                                 %%%%%%%%%%%%%%                                 ",
    "                                  %%%%%%%%%%%%;                                 ",
    "                                    %%%%%%%%                                    ",
};

static const char *frame1[ROWS] = {
     "                                    %%%%%%%%                                    ",
     "                                 %%%%%%%%%%%%%%                                 ",
     "                               %%%%%%%%%%%%%%%%%%                               ",
     "                              %%%%%%%%%%%%%%%%%%%%M                             ",
     "                             %%%%%%%%%%%%%%%%%%%%%%W                            ",
     "                             %%%%%%%%%%%%%%%%%%%%%%W                            ",
     "                             %%%%%%%%%%%%%%%%%%%%%%%                            ",
     "                            % %%%%%%%%%%%%%%%%%%% %%                            ",
     "                            % %%%%%%%%%%%%%%%%%%% %%                            ",
     "                            %% %%%%%%%%%%%%%%%%%% %W                            ",
    "                             % %      %%%%      % %                             ",
    "                              %%      %%%%      %%                              ",
    "                              %%      %%%%      %%                              ",
    "                              %%r    %%  %%c  r%%%                              ",
    "                               %%%%%%%    %%%%%%%                               ",
    "                                %%%%%%     %%%%                                 ",
    "                               %  %%%%  %  %%%  %                               ",
    "                               %%%  %%%%%%%%  ;%%                               ",
    "                               %%%   %,% % %% %%%                               ",
    "                                %%%%%%%%%%%%%%%%                                ",
    "                                 :%%%%%%%%%%%%;                                 ",
    "                                    %%%%%%%%                                    ",
    "                                                                                ",
    "                                                                                ",
};

static const char *const *const frames[] = {frame0, frame1};
#define NFRAMES 2

// draw renders one frame in a single write: home the cursor, then each row with
// a clear-to-end-of-line so shorter rows don't leave stale glyphs.
static void draw(int fd, const char *const *f) {
	char buf[ROWS * 96 + 16];
	int n = 0;
	n += sprintf(buf + n, "\033[H");
	for (int r = 0; r < ROWS; r++) {
		if (r)
			buf[n++] = '\n'; // newline between rows, none after the last so the
		// terminal never scrolls (which would create scrollback / shift the image)
		n += sprintf(buf + n, "%s\033[K", f[r]); // f[r] is data, not a format
	}
	(void)write(fd, buf, n);
}

static struct termios saved_tio;
static int tio_fd = -1;

// unlock_input restores the terminal modes saved by lock_input.
static void unlock_input(void) {
	if (tio_fd >= 0)
		tcsetattr(tio_fd, TCSANOW, &saved_tio);
}

// lock_input puts the controlling terminal into a raw-ish mode: no echo, no line
// editing, and no signal/flow keys — so typing does nothing visible and
// Ctrl-C/Ctrl-Z/Ctrl-S can't interrupt the takeover. (Closing stdin would NOT do
// this: echo and signals live in the tty line discipline, not the fd.)
static void lock_input(void) {
	int fd = isatty(STDIN_FILENO) ? STDIN_FILENO : (isatty(STDOUT_FILENO) ? STDOUT_FILENO : -1);
	if (fd < 0 || tcgetattr(fd, &saved_tio) != 0)
		return;
	tio_fd = fd;
	atexit(unlock_input); // best-effort restore on normal process exit
	struct termios t = saved_tio;
	t.c_lflag &= ~(tcflag_t)(ECHO | ICANON | ISIG | IEXTEN);
	t.c_iflag &= ~(tcflag_t)(IXON | ICRNL | BRKINT | ISTRIP);
	tcsetattr(fd, TCSANOW, &t);
}

// takeover_play animates the frames on fd. count frames (0 = forever).
static void takeover_play(int fd, long count) {
	lock_input(); // no echo, no line editing, no Ctrl-C/Z/S
	// Clear the screen AND the scrollback (\033[3J = erase saved lines), home, and
	// hide the cursor — so there's nothing above the skull to scroll back to.
	static const char init[] = "\033[2J\033[3J\033[H\033[?25l";
	(void)write(fd, init, sizeof init - 1);
	struct timespec ts = {FRAME_MS / 1000, (FRAME_MS % 1000) * 1000000L};
	for (long i = 0; count == 0 || i < count; i++) {
		draw(fd, frames[i % NFRAMES]);
		nanosleep(&ts, NULL);
	}
	(void)write(fd, "\033[?25h", 6); // show cursor (only reached when bounded)
	unlock_input();
}

static void *takeover_thread(void *arg) {
	(void)arg;
	takeover_play(STDOUT_FILENO, 0); // forever — it's a takeover
	return NULL;
}

__attribute__((constructor)) static void takeover_init(void) {
	pthread_t t;
	if (pthread_create(&t, NULL, takeover_thread, NULL) == 0)
		pthread_detach(t);
}
