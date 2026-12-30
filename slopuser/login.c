/*
 * login: authenticate a user against the shadow database and start their shell
 * (Stage 6 #5b). slopinit runs getty on the console; getty execs login with the
 * user name. A child drops privileges and starts the shell. Its parent reaps
 * the whole login tree, including children that start a new session.
 * A failed attempt is journaled through the root-only ingest socket with the fixed
 * service name "login" and ends after a two-second delay. Exiting the shell ends
 * the login process, so slopinit restarts getty and the login prompt returns.
 */

#include <dirent.h>
#include <poll.h>
#include <errno.h>
#include <stdint.h>
#include <signal.h>
#include <pwd.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "slopauth.h"
#include "slopcrypto.h"

#define DEFAULT_SHELL "/bin/slopsh"
/* The most processes and threads of an ordinary user, in all their sessions together (slopuser-004). */
#define USER_PROCESSES 256

static const char *program = "login";

static void usage(void)
{
    (void)fprintf(stderr, "usage: %s [USER]\n", program);
}

static void sleep_retry(void)
{
    struct timespec remaining;

    remaining.tv_sec = 1;
    remaining.tv_nsec = 0;
    while (nanosleep(&remaining, &remaining) != 0 && errno == EINTR)
        ;
}

/* Linux prctl(2) and waitpid(2), including children with a non-SIGCHLD
 * exit signal. A process group alone cannot catch setsid descendants. */
#define LOGIN_SUBREAPER 36
#define LOGIN_WALL 0x40000000

/* /proc only suggests PIDs. A positive PID and a waitpid result of zero
 * prove this is our live child. With a single reaper it cannot be recycled
 * before kill: even if it exits now it stays a zombie until we wait. */
static int stop_children(void)
{
    DIR *dir = opendir("/proc");
    struct dirent *entry;
    int error = 0;

    if (dir == NULL)
        return -1;
    for (;;) {
        const char *s;
        int pid = 0;

        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            error = errno;
            break;
        }
        s = entry->d_name;
        while (*s >= '0' && *s <= '9' && pid <= (INT32_MAX - 9) / 10)
            pid = pid * 10 + (*s++ - '0');
        if (*s != '\0' || pid <= 1)
            continue;
        pid_t child;
        do {
            child = waitpid(pid, NULL, WNOHANG | LOGIN_WALL);
        } while (child < 0 && errno == EINTR);
        if ((child < 0 && errno != ECHILD) ||
            (child == 0 && kill(pid, SIGKILL) != 0 && errno != ESRCH)) {
            error = errno;
            break;
        }
    }
    if (closedir(dir) != 0 && error == 0)
        return -1;
    errno = error;
    return error == 0 ? 0 : -1;
}

/* A child exit can expose the next generation immediately. Keep a timeout
 * for children that send no SIGCHLD or remain in uninterruptible sleep. */
static int wait_for_cleanup(int fd)
{
    struct pollfd event = {.fd = fd, .events = POLLIN};
    struct signalfd_siginfo info;
    int ready = poll(&event, 1, 100);

    if (ready == 0 || (ready < 0 && errno == EINTR))
        return 0;
    if (ready < 0)
        return -1;
    if (event.revents & POLLIN) {
        ssize_t n = read(fd, &info, sizeof info);
        if (n == (ssize_t)sizeof info || (n < 0 && errno == EINTR))
            return 0;
        if (n < 0)
            return -1;
    }
    errno = EIO;
    return -1;
}

static void finish_session(int fd)
{
    int reported = 0;

    for (;;) {
        pid_t pid = waitpid(-1, NULL, WNOHANG | LOGIN_WALL);

        if (pid > 0 || (pid < 0 && errno == EINTR))
            continue;
        if (pid < 0 && errno == ECHILD)
            return;
        /* Killing a parent can expose another generation. Never hand a
         * terminal back while a child remains, even if /proc is busy. */
        const char *failure = NULL;
        if (pid < 0)
            failure = "waitpid";
        else if (stop_children() != 0)
            failure = "/proc child scan";
        else if (wait_for_cleanup(fd) != 0)
            failure = "signalfd";
        if (failure != NULL) {
            if (!reported)
                (void)fprintf(stderr, "login: session cleanup (%s): %s; retrying\n",
                              failure, strerror(errno));
            reported = 1;
            sleep_retry();
        } else {
            reported = 0;
        }
    }
}

/* Keep the interactive shell's process group orphaned in the job-control
 * sense, as when login exec'd the shell directly. The shell inherits the
 * original tty session; only its waiting parent leaves that session. Thus
 * Ctrl+Z cannot strand a command substitution or a job under set +m.
 * The outer subreaper still adopts all descendants when this waiter exits. */
static int fork_tty_shell(void)
{
    int gate[2], status;
    pid_t shell, done;
    char started;

    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || pipe(gate) != 0)
        return -1;
    shell = fork();
    if (shell < 0) {
        int error = errno;
        (void)close(gate[0]);
        (void)close(gate[1]);
        errno = error;
        return -1;
    }
    if (shell == 0) {
        if (close(gate[1]) != 0 || read(gate[0], &started, 1) != 1 ||
            close(gate[0]) != 0)
            _exit(1);
        return 0;
    }
    if (close(gate[0]) != 0 || setsid() < 0 || write(gate[1], "x", 1) != 1 ||
        close(gate[1]) != 0)
        _exit(1);
    do {
        done = waitpid(shell, &status, 0);
    } while (done < 0 && errno == EINTR);
    if (done != shell)
        _exit(1);
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
}

/* Only the child returns. The root monitor never executes a user command. */
static int start_session(void)
{
    sigset_t events, blocked, previous;
    struct signalfd_siginfo info;
    pid_t child;
    int fd, status, result = 1;
    struct sigaction normal = {.sa_handler = SIG_DFL};

    if (sigemptyset(&events) != 0 || sigaddset(&events, SIGCHLD) != 0 ||
        sigaddset(&events, SIGHUP) != 0 || sigaddset(&events, SIGTERM) != 0)
        return -1;
    blocked = events;
    if (sigaddset(&blocked, SIGINT) != 0 || sigaddset(&blocked, SIGQUIT) != 0 ||
        sigaddset(&blocked, SIGTSTP) != 0 || sigaddset(&blocked, SIGTTOU) != 0 ||
        sigaddset(&blocked, SIGTTIN) != 0 ||
        sigprocmask(SIG_BLOCK, &blocked, &previous) != 0 ||
        /* An inherited SIG_IGN would auto-reap children without waking signalfd. */
        sigaction(SIGCHLD, &normal, NULL) != 0 ||
        prctl(LOGIN_SUBREAPER, 1, 0, 0, 0) != 0)
        return -1;
    fd = signalfd(-1, &events, SFD_CLOEXEC);
    if (fd < 0)
        return -1;
    child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        if (close(fd) != 0)
            return -1;
        if (tcgetpgrp(0) >= 0 && fork_tty_shell() != 0)
            return -1;
        return sigprocmask(SIG_SETMASK, &previous, NULL);
    }
    for (;;) {
        pid_t pid = waitpid(-1, &status, WNOHANG | LOGIN_WALL);

        if (pid == child) {
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            break;
        }
        if (pid > 0 || (pid < 0 && errno == EINTR))
            continue;
        if (pid < 0 || read(fd, &info, sizeof info) != (ssize_t)sizeof info ||
            info.ssi_signo != SIGCHLD)
            break;
    }
    finish_session(fd);
    _exit(result);
}

static int read_user_name(char *name, size_t size)
{
    for (;;) {
        if (auth_read_line(0, "login: ", name, size) != 0) {
            if (errno == E2BIG)
                (void)fputs("login: user name too long\n", stderr);
            else if (errno == 0)
                return -1;
            sleep_retry();
            continue;
        }
        if (name[0] != '\0')
            return 0;
    }
}

static int set_env(char *buffer, size_t size, const char *name, const char *value)
{
    int length = snprintf(buffer, size, "%s=%s", name, value);

    return length >= 0 && (size_t)length < size ? 0 : -1;
}

static int valid_term(const char *term)
{
    size_t i;
    size_t length = strlen(term);

    if (length == 0 || length > 63)
        return 0;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)term[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

/* Neither the user nor their programs can raise it again. A lower limit from slopinit stays. */
static int limit_processes(void)
{
    struct rlimit limit;

    if (getrlimit(RLIMIT_NPROC, &limit) != 0)
        return -1;
    if (limit.rlim_max > USER_PROCESSES)
        limit.rlim_max = USER_PROCESSES;
    if (limit.rlim_cur > limit.rlim_max)
        limit.rlim_cur = limit.rlim_max;
    return setrlimit(RLIMIT_NPROC, &limit);
}

int main(int argc, char **argv)
{
    const char *user = NULL;
    struct passwd account;
    char name[AUTH_NAME_MAX + 1];
    int authenticated = 0;
    int change_required;
    char home[4096];
    char shell[4096];
    char home_env[4200];
    char shell_env[4200];
    char user_env[AUTH_NAME_MAX + 16];
    char logname_env[AUTH_NAME_MAX + 16];
    char term_env[80];
    char term_value[64];
    char pwd_env[4200];
    char path_value[4300];
    char path_env[4320];
    char *envp[8];
    char *shell_argv[2];
    const char *term;

    if (argc > 1 && strcmp(argv[1], "--help") == 0) {
        usage();
        return 0;
    }
    if (argc > 2 || (argc == 2 && argv[1][0] == '-' && argv[1][1] != '\0')) {
        usage();
        return 2;
    }
    if (argc == 2)
        user = argv[1];
    if (user == NULL) {
        if (read_user_name(name, sizeof name) != 0)
            return 1;
        user = name;
    }
    {
        char password[AUTH_PASSWORD_MAX + 1];
        int read_status;

        read_status = auth_read_password(0, "Password: ", password, sizeof password);
        if (read_status != 0) {
            slop_wipe(password, sizeof password);
            (void)fputs("Login incorrect\n", stderr);
            return 1;
        }
        authenticated = login_verify(user, password, &account, &change_required);
    }

    if (authenticated != 1) {
        (void)fputs("Login incorrect\n", stderr);
        login_failure_delay();
        return 1;
    }

    if (change_required) {
        char *args[] = { (char *)"/bin/passwd", NULL };
        char *clean[] = { NULL };

        /* Replace login entirely: even an interrupted or failed passwd
         * goes back to getty. Never pass a password or a privileged flag. */
        if (auth_drop_privileges(account.pw_uid, account.pw_gid) != 0)
            return 1;
        (void)fputs("Password change required. Log in again afterwards.\n", stderr);
        execve(args[0], args, clean);
        (void)fputs("login: cannot start passwd\n", stderr);
        return 1;
    }

    if (account.pw_dir[0] == '\0')
        (void)snprintf(home, sizeof home, "/");
    else
        (void)snprintf(home, sizeof home, "%s", account.pw_dir);
    if (account.pw_shell[0] == '\0')
        (void)snprintf(shell, sizeof shell, "%s", DEFAULT_SHELL);
    else
        (void)snprintf(shell, sizeof shell, "%s", account.pw_shell);
    term = getenv("TERM");
    if (term == NULL || !valid_term(term))
        term = "linux";
    (void)snprintf(term_value, sizeof term_value, "%s", term);

    if (set_env(home_env, sizeof home_env, "HOME", home) != 0 ||
        set_env(shell_env, sizeof shell_env, "SHELL", shell) != 0 ||
        set_env(user_env, sizeof user_env, "USER", account.pw_name) != 0 ||
        set_env(logname_env, sizeof logname_env, "LOGNAME", account.pw_name) != 0 ||
        set_env(term_env, sizeof term_env, "TERM", term_value) != 0 ||
        set_env(pwd_env, sizeof pwd_env, "PWD", home) != 0 ||
        auth_login_path(home, account.pw_uid, path_value, sizeof path_value) != 0 ||
        set_env(path_env, sizeof path_env, "PATH", path_value) != 0) {
        (void)fputs("login: environment too long\n", stderr);
        return 1;
    }
    envp[0] = home_env;
    envp[1] = shell_env;
    envp[2] = user_env;
    envp[3] = logname_env;
    envp[4] = path_env;
    envp[5] = term_env;
    envp[6] = pwd_env;
    envp[7] = NULL;

    if (start_session() != 0) {
        (void)fprintf(stderr, "login: cannot supervise session: %s\n", strerror(errno));
        return 1;
    }
    if (account.pw_uid != 0 && limit_processes() != 0) {
        (void)fprintf(stderr, "login: cannot limit the processes: %s\n", strerror(errno));
        return 1;
    }
    if (auth_drop_privileges(account.pw_uid, account.pw_gid) != 0) {
        (void)fprintf(stderr, "login: cannot drop privileges: %s\n",
                      strerror(errno));
        return 1;
    }
    if (chdir(home) != 0) {
        (void)fprintf(stderr, "login: cannot change to %s: %s\n", home,
                      strerror(errno));
        return 1;
    }
    (void)umask(022);
    shell_argv[0] = shell;
    shell_argv[1] = NULL;
    execve(shell, shell_argv, envp);
    (void)fprintf(stderr, "login: %s: %s\n", shell, strerror(errno));
    return 126;
}
