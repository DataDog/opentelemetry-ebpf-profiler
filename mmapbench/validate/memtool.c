// memtool: building blocks for the mmap vs pread memory accounting tests.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MB (1L << 20)
#define PG 4096L

static long status_kb(const char *key) {
	char line[256];
	size_t n = strlen(key);
	long v = -1;
	FILE *f = fopen("/proc/self/status", "r");
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, key, n)) { v = atol(line + n); break; }
	fclose(f);
	return v;
}

static long meminfo_kb(const char *key) {
	char line[256];
	size_t n = strlen(key);
	long v = -1;
	FILE *f = fopen("/proc/meminfo", "r");
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, key, n)) { v = atol(line + n); break; }
	fclose(f);
	return v;
}

// cgstat returns a memory.stat value of the caller's cgroup, in KiB.
static long cgstat(const char *key) {
	char path[512], line[512], cg[400] = "";
	FILE *f = fopen("/proc/self/cgroup", "r");
	if (fgets(line, sizeof line, f)) sscanf(line, "0::%399s", cg);
	fclose(f);
	snprintf(path, sizeof path, "/sys/fs/cgroup%s/memory.stat", cg);
	f = fopen(path, "r");
	if (!f) return -1;
	size_t n = strlen(key);
	long v = -1;
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, key, n) && line[n] == ' ') { v = atol(line + n + 1) / 1024; break; }
	fclose(f);
	return v;
}

static long majflt(void) {
	struct rusage ru;
	getrusage(RUSAGE_SELF, &ru);
	return ru.ru_majflt;
}

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

// ready signals the orchestrator through $READY, then holds for hold seconds.
static void ready(int hold) {
	const char *r = getenv("READY");
	if (r) {
		FILE *f = fopen(r, "w");
		fprintf(f, "%d\n", getpid());
		fclose(f);
	}
	if (hold > 0) sleep(hold);
}

static void evict(const char *p) {
	int fd = open(p, O_RDONLY);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	close(fd);
}

static int openmap(const char *p, long *size, unsigned char **m) {
	int fd = open(p, O_RDONLY);
	if (fd < 0) { perror(p); exit(2); }
	struct stat st;
	fstat(fd, &st);
	*size = st.st_size;
	*m = mmap(NULL, *size, PROT_READ, MAP_SHARED, fd, 0);
	if (*m == MAP_FAILED) { perror("mmap"); exit(2); }
	madvise(*m, *size, MADV_RANDOM); // as the profiler does
	return fd;
}

static void touch(const unsigned char *m, long size) {
	volatile unsigned char s = 0;
	for (long o = 0; o < size; o += PG) s += m[o];
}

static void settle(void) { sleep(3); } // memory.stat is flushed lazily

int main(int argc, char **argv) {
	if (argc < 3) { fprintf(stderr, "usage: memtool cmd args\n"); return 2; }
	const char *cmd = argv[1];

	if (!strcmp(cmd, "mkfile")) { // mkfile PATH MB
		long n = atol(argv[3]);
		int fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
		char *buf = malloc(MB);
		memset(buf, 0x5a, MB);
		for (long i = 0; i < n; i++)
			if (write(fd, buf, MB) != MB) { perror("write"); return 2; }
		fsync(fd);
		close(fd);
		evict(argv[2]);
		return 0;
	}
	if (!strcmp(cmd, "sparse")) { // sparse PATH MB
		int fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
		if (ftruncate(fd, atol(argv[3]) * MB)) { perror("ftruncate"); return 2; }
		close(fd);
		return 0;
	}
	if (!strcmp(cmd, "evict")) { evict(argv[2]); return 0; }
	if (!strcmp(cmd, "resident")) { // resident PATH: percent in page cache (valid for root)
		long size;
		unsigned char *m;
		openmap(argv[2], &size, &m);
		long n = (size + PG - 1) / PG, r = 0;
		unsigned char *v = malloc(n);
		if (mincore(m, size, v)) { perror("mincore"); return 2; }
		for (long i = 0; i < n; i++) r += v[i] & 1;
		printf("%ld\n", 100 * r / n);
		return 0;
	}

	if (!strcmp(cmd, "read")) { // read PATH [hold]
		int fd = open(argv[2], O_RDONLY);
		char *buf = malloc(64 * 1024);
		long tot = 0;
		ssize_t r;
		while ((r = pread(fd, buf, 64 * 1024, tot)) > 0) tot += r;
		printf("read %ld MiB, RssFile %ld MiB\n", tot / MB, status_kb("RssFile:") / 1024);
		fflush(stdout);
		ready(argc > 3 ? atoi(argv[3]) : 0);
		return 0;
	}
	if (!strcmp(cmd, "map")) { // map PATH [hold] [loop_seconds]
		long size;
		unsigned char *m;
		openmap(argv[2], &size, &m);
		int hold = argc > 3 ? atoi(argv[3]) : 0;
		int loop = argc > 4 ? atoi(argv[4]) : 0;
		long f0 = majflt(), maxrss = 0, passes = 0;
		double end = now() + loop;
		do {
			touch(m, size);
			passes++;
			long r = status_kb("RssFile:");
			if (r > maxrss) maxrss = r;
			if (passes == 1) {
				printf("mapped %ld MiB, RssFile %ld MiB\n", size / MB, r / 1024);
				fflush(stdout);
				ready(0);
			}
		} while (now() < end);
		if (loop) {
			printf("loop: %ld passes, max RssFile %ld MiB, majflt %ld\n", passes, maxrss / 1024,
			       majflt() - f0);
			fflush(stdout);
		}
		if (hold > 0) sleep(hold);
		return 0;
	}
	if (!strcmp(cmd, "anon")) { // anon MB [hold]
		long n = atol(argv[2]);
		for (long i = 1; i <= n; i++) {
			char *p = malloc(MB);
			memset(p, 1, MB);
			if (i % 32 == 0) {
				printf("anon %ld MiB\n", i);
				fflush(stdout);
			}
		}
		printf("anon done %ld MiB\n", n);
		fflush(stdout);
		ready(argc > 3 ? atoi(argv[3]) : 0);
		return 0;
	}
	if (!strcmp(cmd, "mlock")) { // mlock PATH [hold]
		long size;
		unsigned char *m;
		openmap(argv[2], &size, &m);
		if (mlock(m, size)) { perror("mlock"); return 2; }
		printf("mlocked %ld MiB\n", size / MB);
		fflush(stdout);
		ready(argc > 3 ? atoi(argv[3]) : 0);
		return 0;
	}
	if (!strcmp(cmd, "pt")) { // pt PATH: page tables charged to own cgroup
		settle();
		long base = cgstat("pagetables");
		long size;
		unsigned char *m;
		openmap(argv[2], &size, &m);
		touch(m, size);
		settle();
		long t = cgstat("pagetables");
		madvise(m, size, MADV_DONTNEED);
		settle();
		long d = cgstat("pagetables");
		munmap(m, size);
		settle();
		long u = cgstat("pagetables");
		printf("pagetables KiB: base %ld, after touch %+ld, after MADV_DONTNEED %+ld, after munmap %+ld"
		       " (mapping %ld MiB)\n", base, t - base, d - base, u - base, size / MB);
		return 0;
	}
	if (!strcmp(cmd, "shmhole")) { // shmhole TMPFS_PATH MB
		long n = atol(argv[3]) * MB;
		int fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
		if (ftruncate(fd, n)) { perror("ftruncate"); return 2; }
		settle();
		long base = cgstat("shmem");
		char *buf = malloc(64 * 1024);
		for (long o = 0; o < n; o += 64 * 1024) pread(fd, buf, 64 * 1024, o);
		settle();
		long r = cgstat("shmem");
		unsigned char *m = mmap(NULL, n, PROT_READ, MAP_SHARED, fd, 0);
		touch(m, n);
		settle();
		long t = cgstat("shmem");
		munmap(m, n);
		settle();
		long u = cgstat("shmem");
		close(fd);
		unlink(argv[2]);
		settle();
		long x = cgstat("shmem");
		printf("shmem KiB: base %ld, after read() %+ld, after mmap touch %+ld, after munmap %+ld,"
		       " after unlink %+ld (file %ld MiB, all holes)\n", base, r - base, t - base, u - base,
		       x - base, n / MB);
		return 0;
	}
	if (!strcmp(cmd, "commit")) { // commit PATH: Committed_AS for file mappings
		int fd = open(argv[2], O_RDWR);
		struct stat st;
		fstat(fd, &st);
		long c0 = meminfo_kb("Committed_AS:");
		void *s = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
		long c1 = meminfo_kb("Committed_AS:");
		void *p = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
		long c2 = meminfo_kb("Committed_AS:");
		printf("Committed_AS MiB: shared read-only map %+ld, private writable map %+ld (file %ld MiB)\n",
		       (c1 - c0) / 1024, (c2 - c1) / 1024, (long)(st.st_size / MB));
		munmap(s, st.st_size);
		munmap(p, st.st_size);
		return 0;
	}
	fprintf(stderr, "unknown command %s\n", cmd);
	return 2;
}
