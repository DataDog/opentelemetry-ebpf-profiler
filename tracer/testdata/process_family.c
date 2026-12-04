#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
  if (argc < 2)
    return 2;
  if (!strcmp(argv[1], "hold-root")) {
    if (printf("%d\n", getpid()) < 0 || fflush(stdout) != 0)
      return 1;
    int action = getchar();
    if (action == 'w') {
      pid_t worker = fork();
      if (worker < 0)
        return 1;
      if (worker == 0) {
        pid_t helper = fork();
        if (helper < 0)
          _exit(1);
        if (helper > 0 && (printf("%d %d\n", getpid(), helper) < 0 || fflush(stdout) != 0))
          _exit(1);
        for (;;)
          pause();
      }
      action = getchar();
    }
    if (action == 'r') {
      execl(argv[0], argv[0], "hold-root", (char *)NULL);
      return 1;
    }
    return action != 'q';
  }

  int tini_root = !strcmp(argv[1], "tini-root");
  if (!tini_root) {
    // Let the test attach its observer first. Don't read ahead into the new image's input.
    char start;
    if (read(STDIN_FILENO, &start, sizeof(start)) != sizeof(start) || start != 's')
      return 0;
  }
  int no_exec = !strcmp(argv[1], "nested-no-exec");
  int live = !strcmp(argv[1], "nested-live") || !strcmp(argv[1], "nested-full");
  int tini = argc == 3 && !strcmp(argv[1], "nested-tini");
  int nested = no_exec || live || tini;
  if (nested && unshare(CLONE_NEWPID) != 0) {
    perror("unshare(CLONE_NEWPID)");
    return 1;
  }

  pid_t child = fork();
  if (child < 0) {
    perror("fork");
    return 1;
  }
  if (child == 0) {
    if (no_exec)
      return printf("%d\n", getpid()) < 0;
    if (tini_root && (printf("%d\n", getpid()) < 0 || fflush(stdout) != 0 || getchar() != 'e'))
      return 1; // Let the test inspect the direct-child marker before first exec.
    if (tini)
      execl(argv[2], argv[0], "tini-root", (char *)NULL);
    else
      execl(argv[0], argv[0], "hold-root", (char *)NULL);
    perror("execl");
    return 1;
  }

  int status;
  if (waitpid(child, &status, 0) < 0) {
    perror("waitpid");
    return 1;
  }
  return !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}
