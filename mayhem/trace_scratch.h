/*
 * Shared scratch-dir helper for the in-process trace harnesses: one private directory per
 * process under $TMPDIR, holding the trace file and whatever the library writes next to it.
 * The process works inside that directory, so reset_scratch() can empty it between inputs and
 * an input's result never depends on an earlier one.
 */
#pragma once
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char scratch_dir[4096];
static int scratch_trace_fd = -1;
#define SCRATCH_TRACE "trace.bin"

static void scratch_remove_all(void) {
  DIR *d = opendir(scratch_dir);
  if (d != NULL) {
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
      if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) unlink(e->d_name);
    }
    closedir(d);
  }
  if (chdir("/") == 0) rmdir(scratch_dir);
}

static void scratch_init(void) {
  const char *tmp = getenv("TMPDIR");
  snprintf(scratch_dir, sizeof(scratch_dir), "%s/libCacheSim_XXXXXX",
           (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
  if (mkdtemp(scratch_dir) == NULL || chdir(scratch_dir) != 0) {
    perror("scratch dir");
    abort();
  }
  atexit(scratch_remove_all);
}

/* empty the directory, then write the input as the trace file; relative paths are inside it */
static void scratch_write_trace(const uint8_t *p, size_t len) {
  DIR *d = opendir(".");
  if (d != NULL) {
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
      if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) unlink(e->d_name);
    }
    closedir(d);
  }
  int fd = open(SCRATCH_TRACE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    perror("open trace");
    abort();
  }
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n <= 0) {
      perror("write trace");
      abort();
    }
    p += n;
    len -= (size_t)n;
  }
  close(fd);
}
