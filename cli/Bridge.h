#include <fido.h>
#include <readpassphrase.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>

// Keep sudo in the foreground terminal group for its prompt and Ctrl-C.
// The 64-byte WireGuard key pair travels over an anonymous pipe.
static inline int runTunnel(const char *script, const void *keys) {
    int fd[2];
    if (pipe(fd) < 0) return -1;
    ssize_t n = write(fd[1], keys, 64);
    close(fd[1]);
    posix_spawn_file_actions_t actions;
    if (n != 64 || posix_spawn_file_actions_init(&actions)) {
        close(fd[0]);
        return -1;
    }
    pid_t pid;
    char *args[] = {"/usr/bin/sudo", "-k", "--", "/bin/sh", "-c", (char *)script, NULL};
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
    int err = posix_spawn_file_actions_adddup2(&actions, fd[0], STDIN_FILENO);
    if (!err) err = posix_spawn(&pid, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    close(fd[0]);
    if (err) return -1;
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return status;
}
