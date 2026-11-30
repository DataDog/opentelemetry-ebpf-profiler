// Probes which events make a read-only MAP_SHARED file mapping fault.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SZ (1 << 20)
static sigjmp_buf jb;
static volatile int last_sig, last_code;

static void handler(int sig, siginfo_t *si, void *uc) {
	last_sig = sig;
	last_code = si->si_code;
	siglongjmp(jb, 1);
}

// probe reads one byte at off and reports what happened.
static void probe(const char *what, volatile unsigned char *m, size_t off) {
	last_sig = 0;
	if (sigsetjmp(jb, 1) == 0) {
		unsigned char v = m[off];
		printf("  %-48s off=%7zu -> ok (byte=0x%02x)\n", what, off, v);
	} else {
		printf("  %-48s off=%7zu -> %s si_code=%d%s\n", what, off,
		       last_sig == SIGBUS ? "SIGBUS" : "SIGSEGV", last_code,
		       last_code == BUS_ADRERR ? " (BUS_ADRERR)" : "");
	}
}

static int mkfile(const char *p, unsigned char fill) {
	int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
	unsigned char *buf = malloc(SZ);
	memset(buf, fill, SZ);
	if (write(fd, buf, SZ) != SZ) abort();
	fsync(fd);
	free(buf);
	return fd;
}

static unsigned char *map(const char *p, int *fdp) {
	int fd = open(p, O_RDONLY);
	unsigned char *m = mmap(NULL, SZ, PROT_READ, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) abort();
	madvise(m, SZ, MADV_RANDOM);
	if (fdp) *fdp = fd;
	return m;
}

static void touch(unsigned char *m) {
	volatile unsigned char s = 0;
	for (size_t i = 0; i < SZ; i += 4096) s += m[i];
}

int main(int argc, char **argv) {
	const char *dir = argc > 1 ? argv[1] : "/tmp";
	char p[256], q[256];
	snprintf(p, sizeof p, "%s/sigbus-test.bin", dir);
	snprintf(q, sizeof q, "%s/sigbus-test.new", dir);
	struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);

	printf("T1 MADV_DONTNEED then access\n");
	int wfd = mkfile(p, 0xaa);
	unsigned char *m = map(p, NULL);
	touch(m);
	madvise(m, SZ, MADV_DONTNEED);
	probe("after MADV_DONTNEED", m, 512 * 1024);

	printf("T2 page cache eviction then access\n");
	madvise(m, SZ, MADV_DONTNEED);
	int rfd = open(p, O_RDONLY);
	posix_fadvise(rfd, 0, 0, POSIX_FADV_DONTNEED);
	close(rfd);
	probe("after DONTNEED + FADV_DONTNEED (re-read)", m, 512 * 1024);

	printf("T3 truncate to 64 KiB while mapped, pages resident and mapped\n");
	touch(m);
	if (ftruncate(wfd, 64 * 1024)) abort();
	probe("inside new EOF", m, 32 * 1024);
	probe("beyond new EOF (was resident+mapped)", m, 512 * 1024);
	probe("last page of the old mapping", m, SZ - 1);

	printf("T4 file grows back to 1 MiB (sparse)\n");
	if (ftruncate(wfd, SZ)) abort();
	probe("previously faulting offset", m, 512 * 1024);
	munmap(m, SZ);
	close(wfd);

	printf("T5 replace via rename\n");
	wfd = mkfile(p, 0xaa);
	close(wfd);
	m = map(p, NULL);
	touch(m);
	close(mkfile(q, 0xbb));
	rename(q, p);
	probe("old mapping after rename", m, 512 * 1024);
	munmap(m, SZ);

	printf("T6 rewrite in place (cp-like: O_TRUNC then write)\n");
	m = map(p, NULL);
	touch(m);
	wfd = open(p, O_WRONLY | O_TRUNC);
	probe("between O_TRUNC and write", m, 512 * 1024);
	unsigned char *buf = malloc(SZ);
	memset(buf, 0xcc, SZ);
	if (write(wfd, buf, SZ) != SZ) abort();
	probe("after rewrite (content changed under us)", m, 512 * 1024);
	munmap(m, SZ);
	close(wfd);
	unlink(p);

	printf("T7 open running executable for writing\n");
	int efd = open("/proc/self/exe", O_WRONLY);
	printf("  open(/proc/self/exe, O_WRONLY) -> %s\n",
	       efd < 0 ? strerror(errno) : "succeeded");
	return 0;
}
