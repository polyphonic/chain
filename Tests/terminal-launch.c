// Test-only launcher: establish a real controlling terminal before exec.
// No Python code runs between fork and exec; input remains in the PTY.
#include <fcntl.h>
#include <stdio.h>
#ifdef __APPLE__
#include <readpassphrase.h>
#endif
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 64;
    if (setsid() < 0) { perror("setsid"); return 70; }
    int fd = open(argv[1], O_RDWR);
    if (fd < 0 || ioctl(fd, TIOCSCTTY, 0) < 0 || tcsetpgrp(fd, getpgrp()) < 0) {
        perror("controlling terminal"); return 70;
    }
    for (int target = 0; target < 3; target++) {
        if (dup2(fd, target) < 0) { perror("dup2"); return 70; }
    }
    if (fd > 2) close(fd);
    if (strcmp(argv[2], "--probe") == 0) {
#ifdef __APPLE__
        char input[64] = {0};
        readpassphrase("Probe (hidden): ", input, sizeof(input), RPP_REQUIRE_TTY | RPP_ECHO_OFF);
        memset_s(input, sizeof(input), 0, sizeof(input));
#endif
        return 1;
    }
    execv(argv[2], argv + 2);
    perror("execv");
    return 70;
}
