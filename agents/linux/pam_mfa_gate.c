/* pam_mfa_gate.so — второй фактор MFA Gate для входа в Linux.
 *
 * Модуль только ведёт разговор с человеком: спрашивает и показывает то, что скажет помощник mfa-gate-login (сеть, TLS, настройки — в нём).
 * Аргументы: after_key — спрашивать только после входа по ключу SSH (иначе PAM_IGNORE); password — самому спросить пароль для проверки в MFA Gate;
 * caller — подтверждает тот, кто запустил команду (su), а не тот, чьи права он получает; auto — экран входа не умеет задавать вопросы;
 * failed — отметка «пароль не подошёл»: следующий вызов откажет, никого не беспокоя (см. gateText в setup_linux.go).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#ifndef HELPER
#define HELPER "/usr/sbin/mfa-gate-login"
#endif

/* Помощник получает чистое окружение: переменные входящего пользователя не должны влиять на TLS и сеть. Причину отказа
 * в syslog пишет сам модуль. */
static pid_t start(int *io, const char *local, const char *autop)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv))
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = {HELPER, "ask", (char *)(local ? local : autop), (char *)(local ? autop : NULL), NULL}, *envp[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", NULL};
        int null = open("/dev/null", O_WRONLY);
        dup2(sv[1], 0);
        dup2(sv[1], 1);
        dup2(null, 2);
        for (int fd = 3; fd < 1024; fd++)
            close(fd);
        signal(SIGPIPE, SIG_DFL);
        /* su и sudo запускает обычный пользователь: нехватка файлов не должна сойти за недоступный MFA Gate, а сигналы — дойти до помощника */
        const struct rlimit files = {1024, 1024};
        if (geteuid() == 0 && (setrlimit(RLIMIT_NOFILE, &files) || setresuid(0, 0, 0)))
            _exit(127);
        execve(HELPER, argv, envp);
        _exit(127);
    }
    close(sv[1]);
    if (pid < 0) {
        close(sv[0]);
        return -1;
    }
    *io = sv[0];
    return pid;
}

/* MSG_NOSIGNAL: помощник мог завершиться, sshd не должен умереть от SIGPIPE */
static int put(int io, const char *s)
{
    size_t left = strlen(s);
    while (left) {
        ssize_t n = send(io, s, left, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        s += n;
        left -= (size_t)n;
    }
    return 0;
}

static int put_line(int io, const char *s)
{
    if (s && strpbrk(s, "\r\n"))
        return -1;
    return put(io, s ? s : "") || put(io, "\n") ? -1 : 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *user = NULL, *rhost = NULL, *password = NULL;
    const void *failed = NULL;
    int after_key = 0, ask_password = 0, caller = 0, ask_auto = 0, io = -1, rc = PAM_AUTH_ERR, status;
    (void)flags;
    for (int i = 0; i < argc; i++)
        after_key |= !strcmp(argv[i], "after_key"), ask_password |= !strcmp(argv[i], "password"),
            caller |= !strcmp(argv[i], "caller"), ask_auto |= !strcmp(argv[i], "auto");
    if (argc && !strcmp(argv[0], "failed")) {
        pam_set_data(pamh, "mfa_gate_failed", pamh, NULL);
        return PAM_AUTH_ERR;
    }
    if (pam_get_data(pamh, "mfa_gate_failed", &failed) == PAM_SUCCESS && failed) {
        pam_set_data(pamh, "mfa_gate_failed", NULL, NULL); /* sudo и login повторяют вход с тем же описателем */
        return PAM_AUTH_ERR;
    }
    if (after_key) {
        const char *how = pam_getenv(pamh, "SSH_AUTH_INFO_0");
        if (!how || strncmp(how, "publickey ", 10))
            return PAM_IGNORE;
    }
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
        return PAM_USER_UNKNOWN;
    if (caller) { /* по uid, а не по PAM_RUSER: его заполняет не всякая su */
        struct passwd *me = getpwuid(getuid());
        if (!me || !(user = strdupa(me->pw_name)))
            return PAM_USER_UNKNOWN;
    }
    pam_get_item(pamh, PAM_RHOST, (const void **)&rhost);
    if (ask_password && pam_get_authtok(pamh, PAM_AUTHTOK, &password, NULL) != PAM_SUCCESS)
        return PAM_AUTH_ERR;

    struct sigaction dfl = {.sa_handler = SIG_DFL}, old;
    sigaction(SIGCHLD, &dfl, &old); /* иначе код возврата помощника может забрать sshd */
    pid_t pid = start(&io, ask_password ? NULL : "local", ask_auto ? "auto" : NULL);
    FILE *in = pid > 0 ? fdopen(io, "r") : NULL;
    char *line = NULL;
    size_t cap = 0;
    int granted = 0;
    if (in && !put_line(io, user) && !put_line(io, rhost) && !put_line(io, password)) {
        ssize_t n;
        while ((n = getline(&line, &cap, in)) > 0) {
            line[strcspn(line, "\n")] = 0;
            if (!strncmp(line, "ASK ", 4)) {
                char *text = strchr(line, '\t'), *reply = NULL;
                if (pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &reply, "%s", text ? text + 1 : line + 4) != PAM_SUCCESS || !reply) {
                    free(reply);
                    break;
                }
                int bad = put_line(io, reply);
                explicit_bzero(reply, strlen(reply));
                free(reply);
                if (bad)
                    break;
            } else if (!strncmp(line, "INFO ", 5)) {
                pam_info(pamh, "%s", line + 5);
            } else if (!strncmp(line, "OK ", 3)) {
                granted = 1;
                pam_syslog(pamh, strcmp(line + 3, "mfa") ? LOG_WARNING : LOG_INFO, "%s: вход разрешён (%s)", user, line + 3);
                break;
            } else if (!strncmp(line, "DENY ", 5)) {
                pam_error(pamh, "%s", line + 5);
                pam_syslog(pamh, LOG_NOTICE, "%s: отказ: %s", user, line + 5);
                break;
            }
        }
    }
    if (in)
        fclose(in);
    else if (io >= 0)
        close(io);
    if (pid > 0) {
        if (!granted)
            kill(pid, SIGTERM);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
        if (granted && WIFEXITED(status) && WEXITSTATUS(status) == 0)
            rc = PAM_SUCCESS;
        else if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
            pam_syslog(pamh, LOG_ERR, "не запускается %s", HELPER);
    }
    sigaction(SIGCHLD, &old, NULL);
    free(line);
    return rc;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh, (void)flags, (void)argc, (void)argv;
    return PAM_SUCCESS;
}
