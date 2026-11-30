// Prints the page cache residency of a file, optionally evicting it first.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
	int fd = open(argv[1], O_RDONLY);
	struct stat st; fstat(fd, &st);
	if (argc > 2) printf("fadvise=%d\n", posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED));
	void *m = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
	long pg = 4096, n = (st.st_size + pg - 1) / pg, r = 0;
	unsigned char *v = malloc(n);
	if (mincore(m, st.st_size, v)) { perror("mincore"); return 1; }
	for (long i = 0; i < n; i++) r += v[i] & 1;
	printf("%s resident %ld/%ld pages (%.1f%%)\n", argv[1], r, n, 100.0 * r / n);
	return 0;
}
