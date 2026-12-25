// setattrlist() with one or both of the file times: the values, and that a kqueue reports NOTE_ATTRIB.
//
// Cases, for setattrlist(), fsetattrlist() and utimensat() (which libc makes a setattrlistat() of):
//  both:         both times are set.
//  modification: only that one is set, the access time stays.
//  access:       only that one is set, the modification time stays.
//  link:         with FSOPT_NOFOLLOW the times of a symbolic link are set, and the file keeps its own.
// Each prints PASS or FAIL, the exit status is 1 if any failed.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *call, const char *name)
{
	printf("%s: %s: %s\n", ok ? "PASS" : "FAIL", call, name);
	failures += !ok;
}

static int is(struct timespec time, long seconds, long nanoseconds)
{
	return time.tv_sec == seconds && time.tv_nsec == nanoseconds;
}

// Whether the file has these times, and the kqueue reported a change of the attributes only.
static int changed(int kq, int fd, long modification, long access)
{
	struct timespec wait = {1, 0};
	struct kevent event;
	struct stat now;

	return kevent(kq, NULL, 0, &event, 1, &wait) == 1 && event.fflags == NOTE_ATTRIB && fstat(fd, &now) == 0
		&& is(now.st_mtimespec, modification, 7) && is(now.st_atimespec, access, 9);
}

int main(void)
{
	char path[] = "/tmp/setattrlist-times.XXXXXX", link[64];
	int fd = mkstemp(path), kq = kqueue();
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT};
	struct timespec times[2];
	struct kevent event;
	struct stat now;

	EV_SET(&event, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_ATTRIB | NOTE_WRITE, 0, NULL);
	if (fd < 0 || kevent(kq, &event, 1, NULL, 0, NULL) != 0) {
		perror("setup");
		return 2;
	}
	for (int by_fd = 0; by_fd < 2; by_fd++) {
		const char *call = by_fd ? "fsetattrlist" : "setattrlist";
#define SET(count) (by_fd ? fsetattrlist(fd, &list, times, (count) * sizeof(times[0]), 0) \
	: setattrlist(path, &list, times, (count) * sizeof(times[0]), 0))

		list.commonattr = ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME;
		times[0] = (struct timespec) {1000 + by_fd, 7};
		times[1] = (struct timespec) {2000, 9};
		check(SET(2) == 0 && changed(kq, fd, 1000 + by_fd, 2000), call, "both");
		list.commonattr = ATTR_CMN_MODTIME;
		times[0] = (struct timespec) {3000, 7};
		check(SET(1) == 0 && changed(kq, fd, 3000, 2000), call, "modification");
		list.commonattr = ATTR_CMN_ACCTIME;
		times[0] = (struct timespec) {4000, 9};
		check(SET(1) == 0 && changed(kq, fd, 3000, 4000), call, "access");
	}

	times[0] = (struct timespec) {5000, 9};
	times[1] = (struct timespec) {6000, 7};
	check(utimensat(AT_FDCWD, path, times, 0) == 0 && changed(kq, fd, 6000, 5000), "utimensat", "both");
	times[0].tv_nsec = UTIME_OMIT;
	times[1] = (struct timespec) {8000, 7};
	check(utimensat(AT_FDCWD, path, times, 0) == 0 && changed(kq, fd, 8000, 5000), "utimensat", "modification");

	snprintf(link, sizeof(link), "%s.link", path);
	symlink(path, link);
	list.commonattr = ATTR_CMN_MODTIME;
	times[0] = (struct timespec) {9000, 7};
	check(setattrlist(link, &list, times, sizeof(times[0]), FSOPT_NOFOLLOW) == 0 && lstat(link, &now) == 0
		&& is(now.st_mtimespec, 9000, 7) && fstat(fd, &now) == 0 && is(now.st_mtimespec, 8000, 7), "setattrlist", "link");
	unlink(link);
	unlink(path);
	printf("%s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
