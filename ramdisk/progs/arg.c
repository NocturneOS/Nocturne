#include <stdio.h>

int main(int argc, char **argv, char **envp) {
  printf("argc = %d\n", argc);

  if (argv == NULL) {
    printf("argv is NULL\n");
    return 10;
  }

  if (argv[argc] != NULL) {
    printf("argv is not NULL-terminated\n");
    return 11;
  }

  printf("argv = %p\n", argv);

  for (int i = 0; i < argc; ++i) {
    printf("argv[%d] = %s\n", i, argv[i] != NULL ? argv[i] : "(null)");
  }

  if (envp == NULL) {
    printf("envp is NULL\n");
    return 12;
  }

  printf("envp = %p\n", envp);

  int env_count = 0;
  for (char **env = envp; *env != NULL; ++env) {
    printf("envp[%d] = %s\n", env_count, *env);
    ++env_count;
  }

  printf("envc = %d\n", env_count);

  return 0;
}
