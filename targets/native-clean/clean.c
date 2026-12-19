// NATIVE-CLEAN - control binary (authored for pipeline validation)
// Every copy is bounded, every compare is constant-time. Must yield zero findings.
#include <stdio.h>
#include <string.h>

void handle_input_safe(const char *user) {
  char buf[64];
  strncpy(buf, user, sizeof(buf) - 1);
  buf[sizeof(buf) - 1] = '\0';
  printf("got: %s\n", buf);
}

void append_path_safe(const char *user) {
  char path[128];
  path[0] = '\0';
  strncat(path, user, sizeof(path) - strlen(path) - 1);
  printf("path: %s\n", path);
}

void format_msg_safe(const char *user) {
  char out[256];
  snprintf(out, sizeof(out), "%s", user);
  printf("msg: %s\n", out);
}

void read_line_safe(void) {
  char line[128];
  if (fgets(line, sizeof(line), stdin) != NULL)
    printf("line: %s\n", line);
}

void copy_chunk_safe(const char *user) {
  char dst[32];
  memcpy(dst, user, sizeof(dst));   /* sizeof-bound: statically verifiable */
  printf("first: %c\n", dst[0]);   /* keep the copy live: defeats DSE */
}

/* constant-time compare: no early exit, no strcmp/memcmp */
int verify_token(const unsigned char *a, const unsigned char *b, unsigned int len) {
  unsigned int i;
  unsigned char diff = 0;
  for (i = 0; i < len; i++)
    diff |= a[i] ^ b[i];
  return diff == 0;
}

int main(int argc, char **argv) {
  if (argc > 1) handle_input_safe(argv[1]);
  if (argc > 2) append_path_safe(argv[2]);
  return 0;
}
