/*
 * getattrlistbulk(2) reports for every entry what lstat(2) and the extended attributes say, also when several threads
 * read folders at the same time.
 *
 * See getattrlistbulk-entries.md.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %d: %s (errno %d)\n", __LINE__, #cond, errno); \
		failures++; \
	} \
} while (0)

struct entry {
	char name[64];
	uint32_t error, type, flags, mode, entries;
	uint64_t file, total, allocated;
	struct timespec modified;
	unsigned char finder[32];
	attribute_set_t returned;
};

static const struct attrlist wanted = {
	.bitmapcount = ATTR_BIT_MAP_COUNT,
	.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME |
	              ATTR_CMN_FNDRINFO | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS | ATTR_CMN_FILEID,
	.dirattr = ATTR_DIR_ENTRYCOUNT,
	.fileattr = ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE,
};

static const char *take(const char *from, void *to, size_t size)
{
	memcpy(to, from, size);
	return from + size;
}

/* Reads a folder with a buffer for a few entries, so that it takes several calls. Returns the number of entries. */
static int list(const char *path, struct entry *entries, int room)
{
	char buffer[1024];
	int count = 0, got;
	int fd = open(path, O_RDONLY | O_DIRECTORY);
	struct attrlist request = wanted;
	if (fd < 0)
		return -1;
	while ((got = getattrlistbulk(fd, &request, buffer, sizeof(buffer), 0)) > 0) {
		const char *record = buffer;
		for (int i = 0; i < got && count < room; i++, count++) {
			struct entry *e = &entries[count];
			uint32_t length;
			attrreference_t name;
			memset(e, 0, sizeof(*e));
			const char *p = take(record, &length, sizeof(length));
			p = take(p, &e->returned, sizeof(e->returned));
			if (e->returned.commonattr & ATTR_CMN_ERROR)
				p = take(p, &e->error, sizeof(e->error));
			const char *reference = p;
			p = take(p, &name, sizeof(name));
			snprintf(e->name, sizeof(e->name), "%s", reference + name.attr_dataoffset);
			if (e->returned.commonattr & ATTR_CMN_OBJTYPE)
				p = take(p, &e->type, sizeof(e->type));
			if (e->returned.commonattr & ATTR_CMN_MODTIME)
				p = take(p, &e->modified, sizeof(e->modified));
			if (e->returned.commonattr & ATTR_CMN_FNDRINFO)
				p = take(p, e->finder, sizeof(e->finder));
			if (e->returned.commonattr & ATTR_CMN_ACCESSMASK)
				p = take(p, &e->mode, sizeof(e->mode));
			if (e->returned.commonattr & ATTR_CMN_FLAGS)
				p = take(p, &e->flags, sizeof(e->flags));
			if (e->returned.commonattr & ATTR_CMN_FILEID)
				p = take(p, &e->file, sizeof(e->file));
			if (e->returned.dirattr & ATTR_DIR_ENTRYCOUNT)
				p = take(p, &e->entries, sizeof(e->entries));
			if (e->returned.fileattr & ATTR_FILE_TOTALSIZE)
				p = take(p, &e->total, sizeof(e->total));
			if (e->returned.fileattr & ATTR_FILE_ALLOCSIZE)
				p = take(p, &e->allocated, sizeof(e->allocated));
			record += length;
		}
	}
	int error = errno;
	close(fd);
	errno = error;
	return got < 0 ? -1 : count;
}

static const struct entry *find(const struct entry *entries, int count, const char *name)
{
	for (int i = 0; i < count; i++)
		if (strcmp(entries[i].name, name) == 0)
			return &entries[i];
	return NULL;
}

static void write_file(const char *name, size_t size)
{
	static const char data[8192];
	int fd = open(name, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(fd >= 0 && write(fd, data, size) == (ssize_t)size);
	close(fd);
}

static void *read_often(void *failed)
{
	struct entry entries[32];
	for (int i = 0; i < 300; i++)
		if (list(".", entries, 32) != 27)
			__atomic_add_fetch((int *)failed, 1, __ATOMIC_RELAXED);
	return NULL;
}

int main(int argc, char **argv)
{
	char folder[1024];
	snprintf(folder, sizeof(folder), "%s/bulk.XXXXXX", argc > 1 ? argv[1] : "/tmp");
	if (!mkdtemp(folder) || chdir(folder)) {
		perror(folder);
		return 2;
	}
	static const unsigned char finder[32] = {'T', 'E', 'X', 'T', 't', 't', 'x', 't'};
	write_file("plain", 5000);
	write_file("empty", 0);
	write_file("closed", 10);
	write_file("labelled", 100);
	write_file("forked", 100);
	CHECK(setxattr("labelled", XATTR_FINDERINFO_NAME, finder, sizeof(finder), 0, 0) == 0);
	CHECK(setxattr("forked", XATTR_RESOURCEFORK_NAME, "fork data", 9, 0, 0) == 0);
	CHECK(chmod("closed", 0) == 0);
	CHECK(symlink("plain", "link") == 0);
	CHECK(mkdir("folder", 0700) == 0);
	for (int i = 0; i < 20; i++) {
		char name[32];
		snprintf(name, sizeof(name), "folder/%d", i);
		write_file(name, 1);
		snprintf(name, sizeof(name), "more-%d", i);
		write_file(name, (size_t)i);
	}

	struct entry entries[64];
	int count = list(".", entries, 64);
	CHECK(count == 27);
	for (int i = 0; i < count; i++) {
		const struct entry *e = &entries[i];
		struct stat st;
		int before = failures;
		CHECK(lstat(e->name, &st) == 0);
		CHECK(e->error == 0);
		CHECK(e->type == (S_ISDIR(st.st_mode) ? 2 : S_ISLNK(st.st_mode) ? 5 : 1));
		CHECK((e->mode & 07777) == (st.st_mode & 07777));
		CHECK(e->file == st.st_ino);
		CHECK(e->modified.tv_sec == st.st_mtimespec.tv_sec && e->modified.tv_nsec == st.st_mtimespec.tv_nsec);
		if (S_ISREG(st.st_mode)) {
			int forked = strcmp(e->name, "forked") == 0;
			CHECK(e->total == (uint64_t)st.st_size + (forked ? 9 : 0));
			CHECK(e->allocated >= (uint64_t)st.st_blocks * 512);
		}
		if (failures != before)
			printf("  entry %s\n", e->name);
	}
	const struct entry *e = find(entries, count, "plain");
	CHECK(e && (e->returned.commonattr & ATTR_CMN_FLAGS) && e->flags == 0);
	CHECK(e && !(e->returned.commonattr & ATTR_CMN_FNDRINFO));
	e = find(entries, count, "closed");
	CHECK(e && (e->returned.commonattr & ATTR_CMN_FLAGS) && e->flags == 0);
	e = find(entries, count, "labelled");
	CHECK(e && (e->returned.commonattr & ATTR_CMN_FNDRINFO) && memcmp(e->finder, finder, sizeof(finder)) == 0);
	e = find(entries, count, "folder");
	CHECK(e && (e->returned.dirattr & ATTR_DIR_ENTRYCOUNT) && e->entries == 20);

	pthread_t threads[6];
	int failed = 0;
	for (int i = 0; i < 6; i++)
		CHECK(pthread_create(&threads[i], NULL, read_often, &failed) == 0);
	for (int i = 0; i < 6; i++)
		pthread_join(threads[i], NULL);
	printf("threads: %d of 1800 readings failed\n", failed);
	failures += failed != 0;

	chdir("/");
	char command[1100];
	snprintf(command, sizeof(command), "rm -rf '%s'", folder);
	system(command);
	printf("RESULT: %s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
