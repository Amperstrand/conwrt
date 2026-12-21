/* tmo.c - a real timeout(1) for this image.
 *
 * Why this exists: OpenWrt 25.12.4 here has no `timeout` applet (verified:
 * `busybox --list | grep timeout` -> nothing, and there is no `sleep` either).
 * Every previous attempt worked around that with `kill -9`, which kills the
 * process before lpac can close its logical APDU channel / send AT+CCHC.
 * An orphaned logical channel poisons the modem's SIM session: subsequent
 * STORE DATA APDUs come back 6985 ("conditions of use not satisfied") on the
 * very first APDU, which looks exactly like a card rejection and is not one.
 *
 * The fix is to give the child a chance to exit cleanly: send SIGTERM first
 * (lpac's signal path closes the channel), wait a grace period, and only then
 * SIGKILL. That is what timeout(1) does by default and what we lacked.
 *
 * Usage:  tmo [-k SECS] [-s SIG] DURATION_MS -- cmd [args...]
 *   default kill-after grace: 10s
 *   default signal: TERM
 * Exit:   child's exit status, or 124 on timeout (timeout(1) convention).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t child_exit_seen = 0;

static void sleep_ms(long ms) {
    struct timespec ts;
    if (ms < 0) ms = 0;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

int main(int argc, char **argv) {
    long dur_ms = 0;
    long kill_after_ms = 10000;
    int first_sig = SIGTERM;
    int i = 1;

    /* Accept -k/-s before OR after the duration. A leading-only loop rejected
     * `tmo 800 -k 2 -- cmd`: the duration ends the option scan, so "-k" became
     * the command name. Options are now consumed wherever they appear before
     * "--"; the first non-option, non-numeric-looking arg is the duration. */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) break;
        if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            kill_after_ms = atol(argv[i + 1]) * 1000;
            argv[i][0] = '\0';
            argv[i + 1][0] = '\0';
            i++;
        } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            const char *s = argv[i + 1];
            if (strcmp(s, "KILL") == 0) first_sig = SIGKILL;
            else if (strcmp(s, "INT") == 0) first_sig = SIGINT;
            else if (strcmp(s, "TERM") == 0) first_sig = SIGTERM;
            else first_sig = atoi(s);
            argv[i][0] = '\0';
            argv[i + 1][0] = '\0';
            i++;
        }
    }
    /* first remaining non-empty arg before "--" is the duration */
    i = 1;
    while (i < argc && argv[i][0] == '\0') i++;
    if (i >= argc) {
        fprintf(stderr, "usage: tmo [-k SECS] [-s SIG] DURATION_MS -- cmd [args...]\n");
        return 125;
    }
    dur_ms = atol(argv[i]);
    i++;
    while (i < argc && (argv[i][0] == '\0' || strcmp(argv[i], "--") == 0)) i++;
    if (i >= argc) {
        fprintf(stderr, "tmo: no command\n");
        return 125;
    }
    if (dur_ms <= 0) dur_ms = 1;

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 125;
    }
    if (pid == 0) {
        /* child: its own process group so a TERM reaches helpers too */
        setpgid(0, 0);
        execvp(argv[i], &argv[i]);
        fprintf(stderr, "tmo: exec %s: %s\n", argv[i], strerror(errno));
        _exit(127);
    }
    setpgid(pid, pid);

    long elapsed = 0;
    const long slice = 100;   /* poll every 100ms */
    int status = 0;
    int timed_out = 0;

    while (elapsed < dur_ms) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return WIFEXITED(status) ? WEXITSTATUS(status)
                                              : 128 + WTERMSIG(status);
        if (r < 0) return 125;
        sleep_ms(slice);
        elapsed += slice;
    }

    /* Timed out: TERM, grace, then KILL. This is the part kill -9 skipped. */
    timed_out = 1;
    kill(-pid, first_sig);
    long waited = 0;
    while (waited < kill_after_ms) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
            fprintf(stderr, "tmo: child exited %ld ms after SIG%d\n", waited, first_sig);
        if (r == pid) return 124;
        if (r < 0) return 125;
        sleep_ms(slice);
        waited += slice;
    }
    fprintf(stderr, "tmo: still alive after grace; SIGKILL\n");
    kill(-pid, SIGKILL);
    waitpid(pid, &status, 0);
    (void)child_exit_seen;
    return timed_out ? 124 : 0;
}
