// Compares memcg charge and RSS for pread vs mmap reads of a cold file.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SZ (256L << 20)

static const char *cgdir;

static long cgval(const char *file, const char *key) {
	char path[512], line[256];
	snprintf(path, sizeof path, "%s/%s", cgdir, file);
	FILE *f = fopen(path, "r");
	long v = -1;
	if (!f) return -1;
	while (fgets(line, sizeof line, f)) {
		if (!key) { v = atol(line); break; }
		size_t n = strlen(key);
		if (!strncmp(line, key, n) && line[n] == ' ') { v = atol(line + n + 1); break; }
	}
	fclose(f);
	return v;
}

static long status(const char *key) {
	char line[256];
	FILE *f = fopen("/proc/self/status", "r");
	long v = -1;
	size_t n = strlen(key);
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, key, n)) { v = atol(line + n + 1); break; }
	fclose(f);
	return v * 1024;
}

struct snap { long cur, file, mapped, active, inactive, anon, rssfile, rssanon; };

static struct snap take(void) {
	sleep(3); // memory.stat is flushed lazily
	struct snap s = {
		cgval("memory.current", NULL), cgval("memory.stat", "file"),
		cgval("memory.stat", "file_mapped"), cgval("memory.stat", "active_file"),
		cgval("memory.stat", "inactive_file"), cgval("memory.stat", "anon"),
		status("RssFile:"), status("RssAnon:"),
	};
	return s;
}

static void report(const char *what, struct snap a, struct snap b) {
#define M(x) ((b.x - a.x) / (1 << 20))
	printf("%-28s memory.current %+5ld  file %+5ld  file_mapped %+5ld  active_file %+5ld"
	       "  inactive_file %+5ld  anon %+4ld | RssFile %+5ld  RssAnon %+4ld (MiB)\n",
	       what, M(cur), M(file), M(mapped), M(active), M(inactive), M(anon), M(rssfile), M(rssanon));
}

static void evict(const char *p) {
	int fd = open(p, O_RDONLY);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	close(fd);
}

int main(int argc, char **argv) {
	const char *p = argv[1];
	cgdir = argv[2];
	int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
	char *buf = malloc(1 << 16);
	memset(buf, 0x5a, 1 << 16);
	for (long off = 0; off < SZ; off += 1 << 16)
		if (write(fd, buf, 1 << 16) != 1 << 16) abort();
	fsync(fd);
	close(fd);

	evict(p);
	struct snap s0 = take();
	fd = open(p, O_RDONLY);
	for (long off = 0; off < SZ; off += 1 << 16)
		if (pread(fd, buf, 1 << 16, off) != 1 << 16) abort();
	struct snap s1 = take();
	report("pread 256 MiB (cold)", s0, s1);

	evict(p);
	s0 = take();
	char *m = mmap(NULL, SZ, PROT_READ, MAP_SHARED, fd, 0);
	madvise(m, SZ, MADV_RANDOM);
	volatile char c = 0;
	for (long off = 0; off < SZ; off += 4096) c += m[off];
	s1 = take();
	report("mmap+touch 256 MiB (cold)", s0, s1);

	for (long off = 0; off < SZ; off += 4096) c += m[off];
	struct snap s2 = take();
	report("second touch pass", s1, s2);

	madvise(m, SZ, MADV_DONTNEED);
	struct snap s3 = take();
	report("MADV_DONTNEED", s2, s3);

	munmap(m, SZ);
	struct snap s4 = take();
	report("munmap", s3, s4);

	close(fd);
	unlink(p);
	struct snap s5 = take();
	report("unlink (drops page cache)", s4, s5);
	return 0;
}
