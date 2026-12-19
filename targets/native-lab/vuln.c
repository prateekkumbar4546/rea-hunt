// NATIVE-LAB - deliberately vulnerable test binary (authored for pipeline validation)
// Planted vulns: N1..N6 (memory-safety), N2 (auth compare)
#include <stdio.h>
#include <string.h>

void handle_input(char *user) {
  char buf[64];
  strcpy(buf, user);          // VULN-N1: strcpy into 64-byte stack buffer
  printf("got: %s\n", buf);
}

void append_path(char *user) {
  char path[128];
  path[0] = '\0';
  strcat(path, user);         // VULN-N3: strcat into 128-byte stack buffer
  printf("path: %s\n", path);
}

void format_msg(char *user) {
  char out[256];
  sprintf(out, user);         // VULN-N4: user-controlled format string into 256-byte buffer
  printf("msg: %s\n", out);
}

void read_line(void) {
  char line[128];
  scanf("%s", line);          // VULN-N5: unbounded %s scanf into 128-byte buffer
  printf("line: %s\n", line);
}

void copy_chunk(char *user, unsigned int len) {
  char dst[32];
  memcpy(dst, user, len);     // VULN-N6: attacker-controlled length into 32-byte buffer
  printf("copied\n");
}

int check_auth(char *supplied, char *expected) {
  return strcmp(supplied, expected) == 0;  // VULN-N2: non-constant-time compare
}

int main(int argc, char **argv) {
  if (argc > 1) handle_input(argv[1]);
  if (argc > 2) append_path(argv[2]);
  return 0;
}
