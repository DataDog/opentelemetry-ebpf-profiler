// Evicts a file, then measures major faults and time touching it via mmap.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static long majflt(void) { struct rusage ru; getrusage(RUSAGE_SELF, &ru); return ru.ru_majflt; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
int main(int argc, char **argv) {
	int fd = open(argv[1], O_RDONLY);
	struct stat st; fstat(fd, &st);
	if (argc > 2) posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	unsigned char *m = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
	madvise(m, st.st_size, MADV_RANDOM);
	long f0 = majflt(); double t0 = now();
	volatile unsigned char s = 0;
	for (off_t o = 0; o < st.st_size; o += 4096) s += m[o];
	printf("%s: touch %ld pages in %.1f ms, majflt %ld\n", argc > 2 ? "evicted" : "warm   ",
	       (long)(st.st_size / 4096), now() - t0, majflt() - f0);
	return 0;
}
