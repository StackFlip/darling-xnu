/*
 * System calls that ordinary apps and their libraries use: files, locks, events, sockets, threads, timers, processes
 * and Foundation's use of them. Every check runs on its own thread, so one that hangs or crashes is reported and the
 * rest still run. Prints one line per check, and exits with the number of failed ones. Output goes to
 * $HOME/Documents/app-idioms.txt when it runs as an iOS app. Give it any argument to print to stdout instead.
 *
 * Known gaps, not checked: fchflags() is not stored, and getpeereid() reports root for other processes.
 */
#import <Foundation/Foundation.h>
#include <aio.h>
#include <arpa/inet.h>
#include <copyfile.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <notify.h>
#include <os/lock.h>
#include <os/proc.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/param.h>
int getentropy(void *, size_t);
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static char dir[1024];
static _Thread_local char *why;
static _Thread_local sigjmp_buf escape;
static _Thread_local int guarded;

#define NEED(x)                                                                                                        \
	do {                                                                                                           \
		if (!(x)) {                                                                                            \
			snprintf(why, 160, "line %d: %s, errno %d", __LINE__, #x, errno);                              \
			return 1;                                                                                      \
		}                                                                                                      \
	} while (0)

static const char *path(const char *name)
{
	static _Thread_local char buffers[4][1200];
	static _Thread_local int next;
	char *p = buffers[next++ % 4];
	snprintf(p, 1200, "%s/%s", dir, name);
	return p;
}

static int file_with(const char *name, const char *text)
{
	int fd = open(path(name), O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0 && text)
		(void)pwrite(fd, text, strlen(text), 0);
	return fd;
}

/* ---- files ---- */
static int t_getpath(void)
{
	int fd = file_with("getpath", "x");
	char p[MAXPATHLEN] = "";
	NEED(fcntl(fd, F_GETPATH, p) == 0);
	struct stat a, b;
	NEED(stat(p, &a) == 0 && fstat(fd, &b) == 0 && a.st_ino == b.st_ino);
	NEED(fcntl(fd, F_GETPATH_NOFIRMLINK, p) == 0);
	return close(fd);
}
static int t_fullfsync(void)
{
	int fd = file_with("sync", "x");
	NEED(fcntl(fd, F_FULLFSYNC) == 0);
	NEED(fcntl(fd, F_BARRIERFSYNC) == 0);
	NEED(fsync(fd) == 0);
	return close(fd);
}
static int t_preallocate(void)
{
	int fd = file_with("prealloc", "x");
	fstore_t s = {F_ALLOCATECONTIG, F_PEOFPOSMODE, 0, 1 << 20, 0};
	if (fcntl(fd, F_PREALLOCATE, &s) != 0) {
		s.fst_flags = F_ALLOCATEALL;
		NEED(fcntl(fd, F_PREALLOCATE, &s) == 0);
	}
	NEED(s.fst_bytesalloc >= 1 << 20);
	struct stat st;
	NEED(fstat(fd, &st) == 0 && st.st_size == 1);
	return close(fd);
}
static int t_punchhole(void)
{
	int fd = file_with("hole", NULL);
	char b[16384];
	memset(b, 7, sizeof b);
	for (int i = 0; i < 4; i++)
		NEED(write(fd, b, sizeof b) == sizeof b);
	struct fpunchhole h = {0, 0, 16384, 16384};
	NEED(fcntl(fd, F_PUNCHHOLE, &h) == 0);
	NEED(pread(fd, b, 1, 20000) == 1 && b[0] == 0);
	struct stat st;
	NEED(fstat(fd, &st) == 0 && st.st_size == 65536);
	return close(fd);
}
static int t_nocache(void)
{
	int fd = file_with("nocache", "x");
	NEED(fcntl(fd, F_NOCACHE, 1) == 0);
	NEED(fcntl(fd, F_RDAHEAD, 0) == 0);
	struct radvisory r = {0, 1};
	NEED(fcntl(fd, F_RDADVISE, &r) == 0);
	return close(fd);
}
static int t_lock(void)
{
	int fd = file_with("lock", "x");
	struct flock l = {0, 1, 0, F_WRLCK, SEEK_SET};
	NEED(fcntl(fd, F_SETLK, &l) == 0);
	pid_t c = fork();
	if (!c) {
		struct flock m = {0, 1, 0, F_WRLCK, SEEK_SET};
		int r = fcntl(fd, F_SETLK, &m) == -1 && (errno == EAGAIN || errno == EACCES);
		m = (struct flock){0, 1, 0, F_WRLCK, SEEK_SET};
		r = r && fcntl(fd, F_GETLK, &m) == 0 && m.l_type == F_WRLCK && m.l_pid == getppid();
		_exit(r ? 0 : 1);
	}
	int s;
	NEED(waitpid(c, &s, 0) == c && s == 0);
	return close(fd);
}
static int t_ofdlock(void)
{
	int fd = file_with("ofd", "x"), other = open(path("ofd"), O_RDWR);
	struct flock l = {0, 1, 0, F_WRLCK, SEEK_SET};
	NEED(fcntl(fd, F_OFD_SETLK, &l) == 0);
	l = (struct flock){0, 1, 0, F_WRLCK, SEEK_SET};
	NEED(fcntl(other, F_OFD_SETLK, &l) == -1 && errno == EAGAIN);
	close(other);
	return close(fd);
}
static int t_flock(void)
{
	int a = file_with("flock", "x"), b = open(path("flock"), O_RDWR | O_EXLOCK | O_NONBLOCK);
	NEED(b >= 0);
	NEED(flock(a, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK);
	NEED(open(path("flock"), O_RDWR | O_EXLOCK | O_NONBLOCK) == -1 && errno == EWOULDBLOCK);
	NEED(open(path("flock"), O_RDWR | O_TRUNC | O_SHLOCK | O_NONBLOCK) == -1);
	struct stat st;
	NEED(fstat(a, &st) == 0 && st.st_size == 1);
	NEED(flock(b, LOCK_UN) == 0 && flock(a, LOCK_EX | LOCK_NB) == 0);
	close(b);
	return close(a);
}
static int t_clonefile(void)
{
	close(file_with("clone-a", "hello"));
	unlink(path("clone-b"));
	int r = clonefile(path("clone-a"), path("clone-b"), 0);
	if (r && errno == ENOTSUP)
		return 0;
	NEED(r == 0);
	char b[6] = "";
	int fd = open(path("clone-b"), O_RDONLY);
	NEED(read(fd, b, 5) == 5 && !strcmp(b, "hello"));
	return close(fd);
}
static int t_copyfile(void)
{
	close(file_with("copy-a", "hello"));
	setxattr(path("copy-a"), "dev.test", "v", 1, 0, 0);
	unlink(path("copy-b"));
	NEED(copyfile(path("copy-a"), path("copy-b"), NULL, COPYFILE_ALL) == 0);
	char v = 0;
	NEED(getxattr(path("copy-b"), "dev.test", &v, 1, 0, 0) == 1 && v == 'v');
	unlink(path("copy-c"));
	NEED(copyfile(path("copy-a"), path("copy-c"), NULL, COPYFILE_CLONE) == 0);
	return 0;
}
static int t_swap(void)
{
	close(file_with("swap-a", "a"));
	close(file_with("swap-b", "bb"));
	NEED(renamex_np(path("swap-a"), path("swap-b"), RENAME_SWAP) == 0);
	struct stat s;
	NEED(stat(path("swap-a"), &s) == 0 && s.st_size == 2);
	NEED(renamex_np(path("swap-a"), path("swap-b"), RENAME_EXCL) == -1 && errno == EEXIST);
	return 0;
}
static int t_xattr(void)
{
	int fd = file_with("xattr", "x");
	NEED(fsetxattr(fd, "com.example.a", "12345", 5, 0, XATTR_CREATE) == 0);
	NEED(fsetxattr(fd, "com.example.a", "1", 1, 0, XATTR_CREATE) == -1 && errno == EEXIST);
	char n[256];
	ssize_t l = flistxattr(fd, n, sizeof n, 0);
	NEED(l > 0 && memmem(n, l, "com.example.a", 14));
	NEED(getxattr(path("xattr"), "none", NULL, 0, 0, 0) == -1 && errno == ENOATTR);
	NEED(fremovexattr(fd, "com.example.a", 0) == 0);
	NEED(setxattr(path("xattr"), "com.apple.MobileBackup", "\1", 1, 0, 0) == 0);
	return close(fd);
}
static int t_bulk(void)
{
	mkdir(path("bulk"), 0755);
	for (int i = 0; i < 40; i++) {
		char n[32];
		snprintf(n, 32, "bulk/f%d", i);
		close(file_with(n, "abc"));
	}
	int d = open(path("bulk"), O_RDONLY | O_DIRECTORY);
	struct attrlist a = {ATTR_BIT_MAP_COUNT,   0, ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE, 0, 0,
			     ATTR_FILE_DATALENGTH, 0};
	char b[4096];
	int n = 0, r;
	while ((r = getattrlistbulk(d, &a, b, sizeof b, 0)) > 0)
		n += r;
	NEED(r == 0);
	NEED(n == 40);
	return close(d);
}
static int t_dir(void)
{
	mkdir(path("dir"), 0755);
	for (int i = 0; i < 300; i++) {
		char n[32];
		snprintf(n, 32, "dir/f%d", i);
		close(file_with(n, NULL));
	}
	DIR *d = opendir(path("dir"));
	struct dirent *e;
	int n = 0;
	long mark = 0;
	while ((e = readdir(d))) {
		if (++n == 100)
			mark = telldir(d);
	}
	NEED(n == 302);
	seekdir(d, mark);
	int m = 0;
	while (readdir(d))
		m++;
	NEED(m == 202);
	rewinddir(d);
	m = 0;
	while ((e = readdir(d))) {
		if (e->d_name[0] == 'f') {
			NEED(unlinkat(dirfd(d), e->d_name, 0) == 0);
		}
	}
	closedir(d);
	NEED(rmdir(path("dir")) == 0);
	return 0;
}
static int t_times(void)
{
	int fd = file_with("times", "x");
	struct timespec t[2] = {{1000, 5000}, {2000, 7000}};
	NEED(futimens(fd, t) == 0);
	struct stat s;
	NEED(fstat(fd, &s) == 0 && s.st_mtimespec.tv_sec == 2000 && s.st_atimespec.tv_sec == 1000);
	NEED(s.st_birthtimespec.tv_sec > 0);
	struct attrlist a = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_CRTIME, 0, 0, 0, 0};
	struct timespec c = {1500, 0};
	NEED(setattrlist(path("times"), &a, &c, sizeof c, 0) == 0);
	return close(fd);
}
static int t_statfs(void)
{
	struct statfs f;
	NEED(statfs(dir, &f) == 0 && f.f_blocks > 0 && f.f_bavail > 0);
	NEED(f.f_bsize >= 512);
	struct statvfs v;
	NEED(statvfs(dir, &v) == 0 && v.f_blocks > 0);
	return 0;
}
static int t_mkstemp(void)
{
	char t[1100];
	snprintf(t, sizeof t, "%s/tmp.XXXXXX", dir);
	int fd = mkstemp(t);
	NEED(fd >= 0);
	NEED(unlink(t) == 0 && ftruncate(fd, 100) == 0);
	struct stat s;
	NEED(fstat(fd, &s) == 0 && s.st_size == 100 && s.st_nlink == 0);
	return close(fd);
}
static int t_protection(void)
{
	int fd = open_dprotected_np(path("prot"), O_RDWR | O_CREAT, 3, 0, 0644);
	NEED(fd >= 0);
	NEED(fcntl(fd, F_SETPROTECTIONCLASS, 3) == 0 || errno == ENOTSUP); /* a Mac without data protection */
	return close(fd);
}
static int t_aio(void)
{
	int fd = file_with("aio", "hello");
	char b[6] = "";
	struct aiocb c = {.aio_fildes = fd, .aio_buf = b, .aio_nbytes = 5};
	NEED(aio_read(&c) == 0);
	const struct aiocb *l[] = {&c};
	NEED(aio_suspend(l, 1, NULL) == 0);
	NEED(aio_error(&c) == 0 && aio_return(&c) == 5 && !strcmp(b, "hello"));
	return close(fd);
}
static int t_vectors(void)
{
	int fd = file_with("vec", NULL);
	struct iovec v[2] = {{"ab", 2}, {"cde", 3}};
	NEED(writev(fd, v, 2) == 5);
	NEED(pwritev(fd, v, 2, 5) == 5);
	char a[4], b[6];
	struct iovec r[2] = {{a, 4}, {b, 6}};
	NEED(preadv(fd, r, 2, 0) == 10 && !memcmp(b, "eabcde", 6));
	return close(fd);
}
static int t_symlink(void)
{
	unlink(path("link"));
	NEED(symlink("getpath", path("link")) == 0);
	char b[64] = "";
	NEED(readlink(path("link"), b, 64) == 7);
	NEED(open(path("link"), O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
	int fd = open(path("link"), O_SYMLINK);
	NEED(fd >= 0);
	struct stat s;
	NEED(fstat(fd, &s) == 0 && S_ISLNK(s.st_mode));
	char r[PATH_MAX];
	NEED(realpath(path("link"), r));
	return close(fd);
}
static int t_at(void)
{
	int d = open(dir, O_DIRECTORY | O_CLOEXEC);
	NEED(d >= 0);
	mkdirat(d, "at", 0755);
	int fd = openat(d, "at/x", O_CREAT | O_RDWR, 0600);
	NEED(fd >= 0);
	NEED(faccessat(d, "at/x", R_OK, 0) == 0);
	NEED(renameat(d, "at/x", d, "at/y") == 0);
	struct stat s;
	NEED(fstatat(d, "at/y", &s, AT_SYMLINK_NOFOLLOW) == 0);
	NEED(unlinkat(d, "at/y", 0) == 0 && unlinkat(d, "at", AT_REMOVEDIR) == 0);
	close(fd);
	return close(d);
}
static int t_fsevents_paths(void)
{
	char b[1024];
	NEED(confstr(_CS_DARWIN_USER_TEMP_DIR, b, sizeof b) > 0);
	NEED(access(b, W_OK) == 0);
	return 0;
}

/* ---- events ---- */
static int kq_wait(int q, struct kevent *e, int ms)
{
	struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
	return kevent(q, NULL, 0, e, 1, &t);
}
static int t_kq_timer(void)
{
	int q = kqueue();
	struct kevent e;
	EV_SET(&e, 1, EVFILT_TIMER, EV_ADD, NOTE_USECONDS, 20000, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	usleep(110000);
	NEED(kq_wait(q, &e, 1000) == 1 && e.filter == EVFILT_TIMER && e.data >= 3);
	return close(q);
}
static int t_kq_user(void)
{
	int q = kqueue();
	struct kevent e;
	EV_SET(&e, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	NEED(kq_wait(q, &e, 0) == 0);
	EV_SET(&e, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	NEED(kq_wait(q, &e, 1000) == 1);
	NEED(kq_wait(q, &e, 0) == 0);
	return close(q);
}
static int t_kq_vnode(void)
{
	int q = kqueue(), fd = file_with("vnode", "x");
	struct kevent e;
	EV_SET(&e, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	       NOTE_WRITE | NOTE_DELETE | NOTE_RENAME | NOTE_EXTEND | NOTE_ATTRIB, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	int w = open(path("vnode"), O_WRONLY | O_APPEND);
	NEED(write(w, "yy", 2) == 2);
	close(w);
	NEED(kq_wait(q, &e, 2000) == 1 && (e.fflags & NOTE_WRITE));
	while (kq_wait(q, &e, 50) == 1) {
	}
	NEED(rename(path("vnode"), path("vnode2")) == 0);
	NEED(kq_wait(q, &e, 2000) == 1 && (e.fflags & NOTE_RENAME));
	while (kq_wait(q, &e, 50) == 1) {
	}
	unlink(path("vnode2"));
	int seen = 0;
	while (kq_wait(q, &e, 500) == 1)
		seen |= e.fflags;
	NEED(seen & NOTE_DELETE);
	close(fd);
	return close(q);
}
static int t_kq_dir(void)
{
	mkdir(path("watch"), 0755);
	int q = kqueue(), fd = open(path("watch"), O_EVTONLY);
	NEED(fd >= 0);
	struct kevent e;
	EV_SET(&e, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	close(file_with("watch/a", "x"));
	NEED(kq_wait(q, &e, 2000) == 1 && (e.fflags & NOTE_WRITE));
	while (kq_wait(q, &e, 50) == 1) {
	}
	unlink(path("watch/a"));
	NEED(kq_wait(q, &e, 2000) == 1);
	close(fd);
	return close(q);
}
static int t_kq_proc(void)
{
	int q = kqueue();
	pid_t c = fork();
	if (!c) {
		usleep(200000);
		_exit(7);
	}
	struct kevent e;
	EV_SET(&e, c, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	NEED(kq_wait(q, &e, 3000) == 1 && (e.fflags & NOTE_EXIT));
	NEED(WEXITSTATUS(e.data) == 7);
	int s;
	NEED(waitpid(c, &s, 0) == c && WEXITSTATUS(s) == 7);
	return close(q);
}
static int t_kq_signal(void)
{
	signal(SIGUSR2, SIG_IGN);
	int q = kqueue();
	struct kevent e;
	EV_SET(&e, SIGUSR2, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	kill(getpid(), SIGUSR2);
	int r = kq_wait(q, &e, 2000);
	snprintf(why, 160, "%d events, signal %ld, count %ld", r, (long)e.ident, (long)e.data);
	close(q);
	return !(r == 1 && e.ident == SIGUSR2 && e.data == 1);
}
static int t_kq_eof(void)
{
	int p[2];
	pipe(p);
	int q = kqueue();
	struct kevent e;
	EV_SET(&e, p[0], EVFILT_READ, EV_ADD, 0, 0, 0);
	NEED(kevent(q, &e, 1, 0, 0, 0) == 0);
	write(p[1], "abc", 3);
	NEED(kq_wait(q, &e, 1000) == 1 && e.data == 3);
	close(p[1]);
	NEED(kq_wait(q, &e, 1000) == 1 && (e.flags & EV_EOF));
	close(p[0]);
	return close(q);
}
static int t_select(void)
{
	int p[2];
	pipe(p);
	fd_set r;
	FD_ZERO(&r);
	FD_SET(p[0], &r);
	struct timeval t = {0, 50000};
	NEED(select(p[0] + 1, &r, 0, 0, &t) == 0);
	write(p[1], "x", 1);
	FD_SET(p[0], &r);
	t.tv_usec = 50000;
	NEED(select(p[0] + 1, &r, 0, 0, &t) == 1);
	struct pollfd f = {p[0], POLLIN, 0};
	NEED(poll(&f, 1, 100) == 1 && f.revents == POLLIN);
	int n = 0;
	NEED(ioctl(p[0], FIONREAD, &n) == 0 && n == 1);
	close(p[1]);
	read(p[0], &n, 1);
	NEED(poll(&f, 1, 100) == 1 && (f.revents & POLLHUP));
	return close(p[0]);
}

/* ---- sockets ---- */
static int listener(int family, struct sockaddr_storage *a, socklen_t *n)
{
	int s = socket(family, SOCK_STREAM, 0);
	memset(a, 0, sizeof *a);
	if (family == AF_INET) {
		struct sockaddr_in *i = (void *)a;
		*i = (struct sockaddr_in){sizeof *i, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
		*n = sizeof *i;
	} else {
		struct sockaddr_in6 *i = (void *)a;
		i->sin6_len = sizeof *i;
		i->sin6_family = AF_INET6;
		i->sin6_addr = in6addr_loopback;
		*n = sizeof *i;
	}
	if (bind(s, (void *)a, *n) || listen(s, 5) || getsockname(s, (void *)a, n))
		return -1;
	return s;
}
static int echo(int family)
{
	struct sockaddr_storage a;
	socklen_t n;
	int s = listener(family, &a, &n);
	NEED(s >= 0);
	int c = socket(family, SOCK_STREAM, 0);
	NEED(connect(c, (void *)&a, n) == 0);
	int x = accept(s, NULL, NULL);
	NEED(x >= 0);
	NEED(send(c, "hi", 2, 0) == 2);
	char b[8];
	NEED(recv(x, b, 8, 0) == 2);
	shutdown(c, SHUT_WR);
	NEED(recv(x, b, 8, 0) == 0);
	struct sockaddr_storage p;
	socklen_t pn = sizeof p;
	NEED(getpeername(x, (void *)&p, &pn) == 0 && p.ss_family == family && p.ss_len == pn);
	close(x);
	close(c);
	return close(s);
}
static int t_tcp4(void)
{
	return echo(AF_INET);
}
static int t_tcp6(void)
{
	return echo(AF_INET6);
}
static int t_sockopts(void)
{
	int s = socket(AF_INET, SOCK_STREAM, 0), v = 1;
	socklen_t n = sizeof v;
	NEED(setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &v, n) == 0);
	NEED(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &v, n) == 0);
	NEED(setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &v, n) == 0);
	NEED(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &v, n) == 0);
	NEED(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &v, n) == 0);
	v = 30;
	NEED(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &v, n) == 0);
	NEED(setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &v, n) == 0);
	v = 0;
	NEED(getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &v, &n) == 0 && v != 0);
	v = 65536;
	NEED(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, n) == 0);
	struct linger l = {1, 0};
	NEED(setsockopt(s, SOL_SOCKET, SO_LINGER, &l, sizeof l) == 0);
	v = -1;
	NEED(getsockopt(s, SOL_SOCKET, SO_ERROR, &v, &n) == 0 && v == 0);
	NEED(getsockopt(s, SOL_SOCKET, SO_TYPE, &v, &n) == 0 && v == SOCK_STREAM);
	return close(s);
}
static int t_refused(void)
{
	struct sockaddr_storage a;
	socklen_t n;
	int s = listener(AF_INET, &a, &n);
	close(s);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(c, F_SETFL, O_NONBLOCK);
	int r = connect(c, (void *)&a, n);
	if (r == -1 && errno == EINPROGRESS) {
		struct pollfd f = {c, POLLOUT, 0};
		NEED(poll(&f, 1, 2000) == 1);
		int v = 0;
		n = sizeof v;
		getsockopt(c, SOL_SOCKET, SO_ERROR, &v, &n);
		errno = v;
	}
	NEED(errno == ECONNREFUSED);
	return close(c);
}
static int t_connectx(void)
{
	struct sockaddr_storage a;
	socklen_t n;
	int s = listener(AF_INET, &a, &n);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	sa_endpoints_t e = {0, NULL, 0, (void *)&a, n};
	NEED(connectx(c, &e, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL) == 0);
	int x = accept(s, 0, 0);
	NEED(x >= 0);
	close(x);
	close(c);
	return close(s);
}
static int t_udp(void)
{
	int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0), v = 1;
	struct sockaddr_in i = {sizeof i, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	NEED(bind(a, (void *)&i, sizeof i) == 0);
	socklen_t n = sizeof i;
	getsockname(a, (void *)&i, &n);
	NEED(setsockopt(a, IPPROTO_IP, IP_RECVDSTADDR, &v, sizeof v) == 0);
	NEED(sendto(b, "hey", 3, 0, (void *)&i, n) == 3);
	char d[16], c[128];
	struct iovec io = {d, 16};
	struct sockaddr_in f;
	struct msghdr m = {&f, sizeof f, &io, 1, c, sizeof c, 0};
	NEED(recvmsg(a, &m, 0) == 3);
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	NEED(h && h->cmsg_type == IP_RECVDSTADDR);
	close(a);
	return close(b);
}
static int t_unix(void)
{
	int p[2];
	NEED(socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0);
	int fd = file_with("passed", "hello");
	char c[CMSG_SPACE(sizeof fd)];
	struct iovec io = {"x", 1};
	struct msghdr m = {0, 0, &io, 1, c, sizeof c, 0};
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	*h = (struct cmsghdr){CMSG_LEN(sizeof fd), SOL_SOCKET, SCM_RIGHTS};
	memcpy(CMSG_DATA(h), &fd, sizeof fd);
	NEED(sendmsg(p[0], &m, 0) == 1);
	close(fd);
	char b;
	io.iov_base = &b;
	m.msg_controllen = sizeof c;
	NEED(recvmsg(p[1], &m, 0) == 1);
	h = CMSG_FIRSTHDR(&m);
	NEED(h && h->cmsg_type == SCM_RIGHTS);
	memcpy(&fd, CMSG_DATA(h), sizeof fd);
	char t[6] = "";
	NEED(pread(fd, t, 5, 0) == 5 && !strcmp(t, "hello"));
	uid_t u;
	gid_t g;
	NEED(getpeereid(p[0], &u, &g) == 0 && u == geteuid() && g == getegid());
	pid_t pid = 0;
	socklen_t n = sizeof pid;
	NEED(getsockopt(p[0], SOL_LOCAL, LOCAL_PEERPID, &pid, &n) == 0 && pid == getpid());
	close(fd);
	close(p[0]);
	return close(p[1]);
}
static int t_unix_path(void)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "/tmp/app-idioms.%d", getpid());
	a.sun_len = SUN_LEN(&a);
	unlink(a.sun_path);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	NEED(bind(s, (void *)&a, sizeof a) == 0 && listen(s, 1) == 0);
	int c = socket(AF_UNIX, SOCK_STREAM, 0);
	NEED(connect(c, (void *)&a, sizeof a) == 0);
	struct stat st;
	NEED(stat(a.sun_path, &st) == 0 && S_ISSOCK(st.st_mode));
	unlink(a.sun_path);
	close(c);
	return close(s);
}
static int t_sendfile(void)
{
	struct sockaddr_storage a;
	socklen_t n;
	int s = listener(AF_INET, &a, &n), c = socket(AF_INET, SOCK_STREAM, 0),
	    fd = file_with("sendfile", "0123456789");
	connect(c, (void *)&a, n);
	int x = accept(s, 0, 0);
	off_t l = 5;
	NEED(sendfile(fd, c, 2, &l, NULL, 0) == 0 && l == 5);
	char b[8] = "";
	NEED(recv(x, b, 5, MSG_WAITALL) == 5 && !strcmp(b, "23456"));
	close(x);
	close(c);
	close(fd);
	return close(s);
}
static int t_resolve(void)
{
	struct addrinfo h = {.ai_socktype = SOCK_STREAM}, *r;
	NEED(getaddrinfo("localhost", "80", &h, &r) == 0);
	freeaddrinfo(r);
	NEED(getaddrinfo("127.0.0.1", "http", &h, &r) == 0 &&
	     ((struct sockaddr_in *)r->ai_addr)->sin_port == htons(80));
	char b[64];
	NEED(getnameinfo(r->ai_addr, r->ai_addrlen, b, 64, NULL, 0, NI_NUMERICHOST) == 0 && !strcmp(b, "127.0.0.1"));
	freeaddrinfo(r);
	return 0;
}
static int t_interfaces(void)
{
	struct ifaddrs *l, *i;
	NEED(getifaddrs(&l) == 0);
	int lo = 0, link = 0;
	for (i = l; i; i = i->ifa_next) {
		lo |= i->ifa_addr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_LOOPBACK);
		link |= i->ifa_addr && i->ifa_addr->sa_family == AF_LINK;
	}
	freeifaddrs(l);
	NEED(lo);
	NEED(link);
	NEED(if_nametoindex("lo0") > 0);
	unsigned en = if_nametoindex("en0");
	NEED(en > 0);
	char b[IF_NAMESIZE];
	NEED(if_indextoname(en, b) && !strcmp(b, "en0"));
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq r = {.ifr_name = "en0"};
	NEED(ioctl(s, SIOCGIFADDR, &r) == 0 && ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr);
	NEED(ioctl(s, SIOCGIFFLAGS, &r) == 0 && (r.ifr_flags & IFF_UP));
	char l2[4096];
	struct ifconf c = {sizeof l2, {l2}};
	NEED(ioctl(s, SIOCGIFCONF, &c) == 0 && memmem(l2, c.ifc_len, "en0", 4) && memmem(l2, c.ifc_len, "lo0", 4));
	return close(s);
}

/* ---- threads and time ---- */
static void *nothing(void *p)
{
	return p;
}
static int t_mutexes(void)
{
	pthread_mutexattr_t a;
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_t m;
	NEED(pthread_mutex_init(&m, &a) == 0);
	NEED(!pthread_mutex_lock(&m) && !pthread_mutex_trylock(&m));
	pthread_mutex_unlock(&m);
	pthread_mutex_unlock(&m);
	NEED(pthread_mutex_destroy(&m) == 0);
	pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
	NEED(pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT) == 0);
	pthread_mutex_init(&m, &a);
	pthread_mutex_lock(&m);
	NEED(pthread_mutex_lock(&m) == EDEADLK);
	pthread_mutex_unlock(&m);
	NEED(pthread_mutex_unlock(&m) == EPERM);
	os_unfair_lock l = OS_UNFAIR_LOCK_INIT;
	NEED(os_unfair_lock_trylock(&l) && !os_unfair_lock_trylock(&l));
	os_unfair_lock_unlock(&l);
	return 0;
}
static pthread_mutex_t contended = PTHREAD_MUTEX_INITIALIZER;
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static int counter, rwcounter;
static void *contend(void *p)
{
	for (int i = 0; i < 20000; i++) {
		pthread_mutex_lock(&contended);
		counter++;
		pthread_mutex_unlock(&contended);
		if (i % 8) {
			pthread_rwlock_rdlock(&rw);
			pthread_rwlock_unlock(&rw);
		} else {
			pthread_rwlock_wrlock(&rw);
			rwcounter++;
			pthread_rwlock_unlock(&rw);
		}
	}
	return p;
}
static int t_contention(void)
{
	pthread_t t[8];
	for (int i = 0; i < 8; i++)
		NEED(!pthread_create(&t[i], 0, contend, 0));
	for (int i = 0; i < 8; i++)
		pthread_join(t[i], 0);
	NEED(counter == 160000 && rwcounter == 20000);
	return 0;
}
static int t_condition(void)
{
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t c = PTHREAD_COND_INITIALIZER;
	pthread_mutex_lock(&m);
	struct timespec r = {0, 50000000};
	NEED(pthread_cond_timedwait_relative_np(&c, &m, &r) == ETIMEDOUT);
	struct timeval n;
	gettimeofday(&n, 0);
	struct timespec a = {n.tv_sec, n.tv_usec * 1000 + 1000};
	if (a.tv_nsec > 999999999)
		a.tv_sec++, a.tv_nsec -= 1000000000;
	NEED(pthread_cond_timedwait(&c, &m, &a) == ETIMEDOUT);
	pthread_mutex_unlock(&m);
	return 0;
}
static int t_attributes(void)
{
	pthread_attr_t a;
	pthread_attr_init(&a);
	NEED(pthread_attr_setstacksize(&a, 1 << 20) == 0);
	NEED(pthread_attr_set_qos_class_np(&a, QOS_CLASS_UTILITY, 0) == 0);
	pthread_t t;
	void *r;
	NEED(pthread_create(&t, &a, nothing, &a) == 0);
	NEED(pthread_join(t, &r) == 0 && r == &a);
	NEED(pthread_setname_np("idiom") == 0);
	char n[32];
	NEED(pthread_getname_np(pthread_self(), n, 32) == 0 && !strcmp(n, "idiom"));
	uint64_t id = 0;
	NEED(pthread_threadid_np(NULL, &id) == 0 && id);
	NEED(pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) == 0);
	NEED(qos_class_self() == QOS_CLASS_USER_INITIATED);
	struct sched_param p;
	int policy;
	NEED(pthread_getschedparam(pthread_self(), &policy, &p) == 0);
	p.sched_priority = 40;
	NEED(pthread_setschedparam(pthread_self(), SCHED_RR, &p) == 0);
	NEED(pthread_get_stacksize_np(pthread_self()) >= 1 << 19);
	return 0;
}
static int t_realtime(void)
{
	mach_timebase_info_data_t b;
	mach_timebase_info(&b);
	double k = (double)b.denom / b.numer;
	thread_time_constraint_policy_data_t p = {(uint32_t)(5e6 * k), (uint32_t)(1e6 * k), (uint32_t)(3e6 * k), 1};
	NEED(thread_policy_set(mach_thread_self(), THREAD_TIME_CONSTRAINT_POLICY, (thread_policy_t)&p,
			       THREAD_TIME_CONSTRAINT_POLICY_COUNT) == 0);
	uint64_t s = mach_absolute_time();
	NEED(mach_wait_until(s + (uint64_t)(20e6 * k)) == 0);
	double ms = (mach_absolute_time() - s) / k / 1e6;
	NEED(ms >= 20 && ms < 200);
	return 0;
}
static int t_clocks(void)
{
	clockid_t c[] = {CLOCK_REALTIME,   CLOCK_MONOTONIC,	     CLOCK_MONOTONIC_RAW,    CLOCK_MONOTONIC_RAW_APPROX,
			 CLOCK_UPTIME_RAW, CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID};
	for (int i = 0; i < 7; i++) {
		struct timespec t;
		NEED(clock_gettime(c[i], &t) == 0 && (t.tv_sec || t.tv_nsec));
	}
	NEED(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) > 0 && mach_absolute_time() <= mach_continuous_time());
	return 0;
}
static int t_named_semaphore(void)
{
	sem_unlink("idiom");
	sem_t *s = sem_open("idiom", O_CREAT | O_EXCL, 0600, 1);
	NEED(s != SEM_FAILED);
	NEED(sem_trywait(s) == 0);
	NEED(sem_trywait(s) == -1 && errno == EAGAIN);
	NEED(sem_post(s) == 0 && sem_wait(s) == 0);
	sem_close(s);
	return sem_unlink("idiom");
}
static int t_shared_memory(void)
{
	shm_unlink("idiom");
	int fd = shm_open("idiom", O_CREAT | O_RDWR | O_EXCL, 0600);
	NEED(fd >= 0);
	NEED(ftruncate(fd, 65536) == 0);
	volatile char *a = mmap(0, 65536, 3, MAP_SHARED, fd, 0), *b = mmap(0, 65536, 3, MAP_SHARED, fd, 0);
	NEED(a != MAP_FAILED && b != MAP_FAILED);
	a[5] = 9;
	NEED(b[5] == 9);
	close(fd);
	return shm_unlink("idiom");
}
static _Atomic int hits;
static void on_signal(int s)
{
	hits++;
}
static int t_signals(void)
{
	struct sigaction a = {.sa_handler = on_signal};
	sigaction(SIGUSR1, &a, NULL);
	hits = 0;
	pthread_kill(pthread_self(), SIGUSR1);
	NEED(hits == 1);
	sigset_t s, o;
	sigemptyset(&s);
	sigaddset(&s, SIGUSR1);
	pthread_sigmask(SIG_BLOCK, &s, &o);
	pthread_kill(pthread_self(), SIGUSR1);
	NEED(hits == 1);
	int g = 0;
	NEED(sigwait(&s, &g) == 0 && g == SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &o, 0);
	NEED(hits == 1);
	return 0;
}
static int t_timer_signal(void)
{
	struct sigaction a = {.sa_handler = on_signal};
	sigaction(SIGALRM, &a, NULL);
	hits = 0;
	struct itimerval t = {{0, 0}, {0, 30000}};
	NEED(setitimer(ITIMER_REAL, &t, 0) == 0);
	for (int i = 0; i < 100 && !hits; i++)
		usleep(10000);
	NEED(hits == 1);
	return 0;
}
static int t_backtrace(void)
{
	void *b[32];
	int n = backtrace(b, 32);
	NEED(n >= 3);
	char **s = backtrace_symbols(b, n);
	NEED(s && strstr(s[0], "t_backtrace"));
	free(s);
	Dl_info i;
	NEED(dladdr(b[0], &i) && i.dli_fname);
	return 0;
}

/* ---- process ---- */
static int t_sysctls(void)
{
	char b[256];
	size_t n;
	const char *text[] = {"hw.machine",   "kern.osversion", "kern.osproductversion",
			      "kern.version", "kern.hostname",	"hw.model"};
	for (int i = 0; i < 6; i++) {
		n = sizeof b;
		if (sysctlbyname(text[i], b, &n, 0, 0) || n < 2) {
			snprintf(why, 160, "%s errno %d", text[i], errno);
			return 1;
		}
	}
	const char *num[] = {"hw.ncpu",
			     "hw.physicalcpu",
			     "hw.logicalcpu",
			     "hw.activecpu",
			     "hw.memsize",
			     "hw.pagesize",
			     "hw.cachelinesize",
			     "hw.l1dcachesize",
			     "hw.l2cachesize",
			     "kern.argmax",
			     "kern.maxfilesperproc",
			     "hw.cputype",
			     "hw.nperflevels",
			     "hw.perflevel0.logicalcpu"};
	for (int i = 0; i < 14; i++) {
		uint64_t v = 0;
		n = sizeof v;
		if (sysctlbyname(num[i], &v, &n, 0, 0) || !v) {
			snprintf(why, 160, "%s errno %d value %llu", num[i], errno, v);
			return 1;
		}
	}
	struct timeval boot;
	n = sizeof boot;
	int m[] = {CTL_KERN, KERN_BOOTTIME};
	NEED(sysctl(m, 2, &boot, &n, 0, 0) == 0 && boot.tv_sec > 0);
	return 0;
}
static int t_debugged(void)
{
	struct kinfo_proc p;
	size_t n = sizeof p;
	int m[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
	NEED(sysctl(m, 4, &p, &n, 0, 0) == 0 && n == sizeof p);
	NEED(p.kp_proc.p_pid == getpid() && !(p.kp_proc.p_flag & P_TRACED));
	NEED(p.kp_proc.p_starttime.tv_sec > 1600000000);
	return 0;
}
static int t_task_info(void)
{
	task_vm_info_data_t v;
	mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
	NEED(task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&v, &n) == 0 && v.phys_footprint > 0);
	mach_task_basic_info_data_t b;
	n = MACH_TASK_BASIC_INFO_COUNT;
	NEED(task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&b, &n) == 0 && b.resident_size > 0);
	thread_act_array_t t;
	NEED(task_threads(mach_task_self(), &t, &n) == 0 && n > 0);
	thread_basic_info_data_t i;
	mach_msg_type_number_t c = THREAD_BASIC_INFO_COUNT;
	NEED(thread_info(t[0], THREAD_BASIC_INFO, (thread_info_t)&i, &c) == 0);
	task_thread_times_info_data_t tt;
	n = TASK_THREAD_TIMES_INFO_COUNT;
	NEED(task_info(mach_task_self(), TASK_THREAD_TIMES_INFO, (task_info_t)&tt, &n) == 0);
	vm_statistics64_data_t s;
	n = HOST_VM_INFO64_COUNT;
	NEED(host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&s, &n) == 0 && s.free_count > 0);
	host_cpu_load_info_data_t l;
	n = HOST_CPU_LOAD_INFO_COUNT;
	NEED(host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&l, &n) == 0);
	return 0;
}
static int t_cpu_info(void)
{
	natural_t cpus;
	processor_info_array_t i;
	mach_msg_type_number_t n;
	NEED(host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &cpus, &i, &n) == 0 && cpus > 0);
	vm_deallocate(mach_task_self(), (vm_address_t)i, n * sizeof(int));
	return 0;
}
// Apple's H.264 encoder reads the policy of its worker threads, and gives up on policy 0.
static int t_thread_policy(void)
{
	mach_port_t t = mach_thread_self();
	thread_basic_info_data_t i;
	mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
	NEED(thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&i, &n) == 0 && i.policy == POLICY_TIMESHARE);
	policy_timeshare_info_data_t p;
	n = POLICY_TIMESHARE_INFO_COUNT;
	NEED(thread_info(t, THREAD_SCHED_TIMESHARE_INFO, (thread_info_t)&p, &n) == 0);
	NEED(p.base_priority > 0 && p.base_priority <= p.max_priority && !p.depressed);
	policy_rr_info_data_t r;
	n = POLICY_RR_INFO_COUNT;
	NEED(thread_info(t, THREAD_SCHED_RR_INFO, (thread_info_t)&r, &n) == KERN_INVALID_POLICY);
	return 0;
}

static int t_cpu_time(void)
{
	volatile unsigned x = 0;
	for (uint64_t e = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 400000000;
	     clock_gettime_nsec_np(CLOCK_UPTIME_RAW) < e;)
		x++;
	thread_basic_info_data_t i;
	mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
	NEED(thread_info(mach_thread_self(), THREAD_BASIC_INFO, (thread_info_t)&i, &n) == 0);
	long ms = i.user_time.seconds * 1000 + i.user_time.microseconds / 1000 + i.system_time.seconds * 1000 +
		  i.system_time.microseconds / 1000;
	snprintf(why, 160, "%ld ms, %d of 1000", ms, i.cpu_usage);
	if (ms < 50 || i.cpu_usage < 100)
		return 1;
	task_thread_times_info_data_t t;
	n = TASK_THREAD_TIMES_INFO_COUNT;
	NEED(task_info(mach_task_self(), TASK_THREAD_TIMES_INFO, (task_info_t)&t, &n) == 0 &&
	     t.user_time.seconds * 1000 + t.user_time.microseconds / 1000 > 50);
	return 0;
}
static int t_limits(void)
{
	struct rlimit r;
	NEED(getrlimit(RLIMIT_NOFILE, &r) == 0);
	r.rlim_cur = r.rlim_max < 4096 ? r.rlim_max : 4096;
	NEED(setrlimit(RLIMIT_NOFILE, &r) == 0);
	struct rusage u;
	NEED(getrusage(RUSAGE_SELF, &u) == 0 && u.ru_maxrss > 1 << 20);
	NEED(getdtablesize() > 0);
	return 0;
}
static int t_memory_left(void)
{
	size_t n = os_proc_available_memory();
	snprintf(why, 160, "%zu", n);
	return n != 0; /* no limit in a simulator */
}
static int t_random(void)
{
	char b[256] = {0}, z[256] = {0};
	NEED(getentropy(b, 256) == 0 && memcmp(b, z, 256));
	arc4random_buf(b, 256);
	int fd = open("/dev/urandom", O_RDONLY);
	NEED(fd >= 0 && read(fd, b, 256) == 256);
	return close(fd);
}
static int t_names(void)
{
	struct utsname u;
	NEED(uname(&u) == 0 && !strcmp(u.sysname, "Darwin"));
	char h[256];
	NEED(gethostname(h, 256) == 0 && h[0]);
	uint32_t n = 256;
	NEED(_NSGetExecutablePath(h, &n) == 0 && access(h, R_OK) == 0);
	return 0;
}
static int t_wait_status(void)
{
	pid_t c = fork();
	if (!c) {
		signal(SIGTERM, SIG_DFL);
		for (;;)
			pause();
	}
	usleep(50000);
	kill(c, SIGTERM);
	int s;
	struct rusage r;
	NEED(wait4(c, &s, 0, &r) == c && WIFSIGNALED(s) && WTERMSIG(s) == SIGTERM);
	return 0;
}
static int t_notify(void)
{
	int t, c = 0;
	NEED(notify_register_check("dev.stackflip.idiom", &t) == 0);
	NEED(notify_check(t, &c) == 0);
	NEED(notify_post("dev.stackflip.idiom") == 0);
	for (int i = 0; i < 100; i++) {
		c = 0;
		notify_check(t, &c);
		if (c)
			break;
		usleep(10000);
	}
	NEED(c);
	uint64_t v = 0;
	NEED(notify_set_state(t, 77) == 0 && notify_get_state(t, &v) == 0 && v == 77);
	return notify_cancel(t);
}

/* ---- dispatch and Foundation ---- */
static int t_dispatch_file(void)
{
	int fd = file_with("dsource", "x");
	dispatch_semaphore_t s = dispatch_semaphore_create(0);
	dispatch_source_t d = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, open(path("dsource"), O_EVTONLY),
						     DISPATCH_VNODE_WRITE, dispatch_get_global_queue(0, 0));
	dispatch_source_set_event_handler(d, ^{
	  dispatch_semaphore_signal(s);
	});
	dispatch_resume(d);
	usleep(50000);
	write(fd, "yy", 2);
	NEED(dispatch_semaphore_wait(s, dispatch_time(0, 3 * NSEC_PER_SEC)) == 0);
	dispatch_source_cancel(d);
	return close(fd);
}
static int t_dispatch_io(void)
{
	close(file_with("dio", "hello"));
	dispatch_semaphore_t s = dispatch_semaphore_create(0);
	__block size_t n = 0;
	dispatch_io_t c =
	    dispatch_io_create_with_path(DISPATCH_IO_STREAM, path("dio"), O_RDONLY, 0, dispatch_get_global_queue(0, 0),
					 ^(int e){
					 });
	NEED(c);
	dispatch_io_read(c, 0, SIZE_MAX, dispatch_get_global_queue(0, 0), ^(bool done, dispatch_data_t d, int e) {
	  if (d)
		  n += dispatch_data_get_size(d);
	  if (done)
		  dispatch_semaphore_signal(s);
	});
	NEED(dispatch_semaphore_wait(s, dispatch_time(0, 3 * NSEC_PER_SEC)) == 0 && n == 5);
	return 0;
}
static int t_dispatch_many(void)
{
	__block _Atomic int n = 0;
	dispatch_group_t g = dispatch_group_create();
	for (int i = 0; i < 2000; i++)
		dispatch_group_async(
		    g, dispatch_get_global_queue(i % 2 ? QOS_CLASS_UTILITY : QOS_CLASS_USER_INITIATED, 0), ^{
		      n++;
		    });
	NEED(dispatch_group_wait(g, dispatch_time(0, 5 * NSEC_PER_SEC)) == 0 && n == 2000);
	__block _Atomic long sum = 0;
	dispatch_apply(1000, DISPATCH_APPLY_AUTO, ^(size_t i) {
	  sum += i;
	});
	NEED(sum == 499500);
	return 0;
}
/* Audio queues share their buffers like this. */
extern kern_return_t mach_memory_entry_ownership(mach_port_t, task_t, int, int);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
				 mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t,
				 vm_inherit_t);
static int t_tagged_memory(void)
{
	memory_object_size_t size = 65536;
	mach_port_t entry = 0;
	NEED(mach_make_memory_entry_64(mach_task_self(), &size, 0,
				       MAP_MEM_NAMED_CREATE | MAP_MEM_LEDGER_TAGGED | VM_PROT_DEFAULT, &entry,
				       0) == KERN_SUCCESS &&
	     size == 65536);
	mach_vm_address_t a = 0, b = 0;
	NEED(mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_ANYWHERE, entry, 0, 0, 3, 3, VM_INHERIT_NONE) ==
	     KERN_SUCCESS);
	NEED(mach_vm_map(mach_task_self(), &b, size, 0, VM_FLAGS_ANYWHERE, entry, 0, 0, 3, 3, VM_INHERIT_NONE) ==
	     KERN_SUCCESS);
	*(int *)a = 42;
	NEED(*(int *)b == 42);
	NEED(mach_memory_entry_ownership(entry, mach_task_self(), VM_LEDGER_TAG_MEDIA, 0) == KERN_SUCCESS);
	NEED(mach_memory_entry_ownership(entry, mach_task_self(), 99, 0) == KERN_INVALID_ARGUMENT);
	NEED(mach_memory_entry_ownership(mach_task_self(), mach_task_self(), VM_LEDGER_TAG_MEDIA, 0) ==
	     KERN_INVALID_ARGUMENT);
	NEED(mach_memory_entry_ownership(entry, mach_task_self(), VM_LEDGER_TAG_NETWORK, 0) == KERN_NO_ACCESS);
	return mach_port_deallocate(mach_task_self(), entry);
}
extern int memorystatus_control(uint32_t, int32_t, uint32_t, void *, size_t);
static int t_memorystatus(void)
{
	char b[256];
	NEED(memorystatus_control(1, 0, 0, b, sizeof b) == -1 && errno == EPERM);
	return 0;
}
static int t_dispatch_memory(void)
{
	dispatch_source_t d = dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, 0,
						     DISPATCH_MEMORYPRESSURE_WARN, dispatch_get_global_queue(0, 0));
	NEED(d);
	dispatch_source_set_event_handler(d, ^{
					  });
	dispatch_resume(d);
	dispatch_source_cancel(d);
	return 0;
}
static int t_coordinator(void)
{
	NSURL *u = [NSURL fileURLWithPath:@(path("coord"))];
	__block BOOL ran = NO;
	NSError *e = nil;
	[[NSFileCoordinator new] coordinateWritingItemAtURL:u
						    options:0
						      error:&e
						 byAccessor:^(NSURL *n) {
						   ran = [@"x" writeToURL:n atomically:YES encoding:4 error:NULL];
						 }];
	NEED(ran && !e);
	return 0;
}
static int t_file_manager(void)
{
	NSFileManager *m = NSFileManager.defaultManager;
	NSError *e = nil;
	NSString *d = @(path("fm"));
	[m removeItemAtPath:d error:NULL];
	NEED([m createDirectoryAtPath:[d stringByAppendingString:@"/a/b"]
	    withIntermediateDirectories:YES
			     attributes:@{NSFileProtectionKey : NSFileProtectionComplete}
				  error:&e]);
	NEED([@"hi" writeToFile:[d stringByAppendingString:@"/a/b/f"] atomically:YES encoding:4 error:&e]);
	NEED([m copyItemAtPath:[d stringByAppendingString:@"/a"] toPath:[d stringByAppendingString:@"/c"] error:&e]);
	NSURL *f = [NSURL fileURLWithPath:[d stringByAppendingString:@"/c/b/f"]];
	NEED([f setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:&e]);
	id v;
	NEED([f getResourceValue:&v forKey:NSURLIsExcludedFromBackupKey error:&e] && [v boolValue]);
	NEED([f getResourceValue:&v forKey:NSURLVolumeAvailableCapacityForImportantUsageKey error:&e] &&
	     [v longLongValue] > 0);
	NEED([[m attributesOfFileSystemForPath:d error:&e][NSFileSystemFreeSize] longLongValue] > 0);
	NSURL *r = [m replaceItemAtURL:f
			  withItemAtURL:[NSURL fileURLWithPath:[d stringByAppendingString:@"/a/b/f"]]
			 backupItemName:nil
				options:0
		       resultingItemURL:NULL
				  error:&e]
		       ? f
		       : nil;
	NEED(r);
	NEED([m removeItemAtPath:d error:&e]);
	return 0;
}
static int t_defaults(void)
{
	NSUserDefaults *u = NSUserDefaults.standardUserDefaults;
	[u setObject:@"v" forKey:@"idiom"];
	NEED([u synchronize] && [[u stringForKey:@"idiom"] isEqual:@"v"]);
	return 0;
}
static int t_session(void)
{
	struct sockaddr_storage a;
	socklen_t n;
	int s = listener(AF_INET, &a, &n);
	int port = ntohs(((struct sockaddr_in *)&a)->sin_port);
	dispatch_async(dispatch_get_global_queue(0, 0), ^{
	  int c = accept(s, 0, 0);
	  char b[4096];
	  (void)read(c, b, sizeof b);
	  const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
	  write(c, r, strlen(r));
	  close(c);
	});
	dispatch_semaphore_t w = dispatch_semaphore_create(0);
	__block NSString *got;
	__block NSError *err;
	[[[NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.ephemeralSessionConfiguration]
	      dataTaskWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%d/", port]]
	    completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
	      got = d ? [[NSString alloc] initWithData:d encoding:4] : nil;
	      err = e;
	      dispatch_semaphore_signal(w);
	    }] resume];
	NEED(dispatch_semaphore_wait(w, dispatch_time(0, 10 * NSEC_PER_SEC)) == 0);
	if (![got isEqual:@"ok"]) {
		snprintf(why, 160, "%s", err.description.UTF8String ?: "no data");
		return 1;
	}
	return close(s);
}
static int sql(sqlite3 *d, const char *q)
{
	return sqlite3_exec(d, q, 0, 0, 0);
}
static int t_sqlite_wal(void)
{
	sqlite3 *a, *b;
	unlink(path("db"));
	NEED(!sqlite3_open(path("db"), &a) && !sqlite3_open(path("db"), &b));
	NEED(
	    !sql(a, "pragma journal_mode=wal; pragma fullfsync=1; create table t(x); begin; insert into t values(1);"));
	NEED(sql(b, "begin immediate") == SQLITE_BUSY);
	NEED(!sql(a, "commit") && !sql(b, "insert into t values(2); pragma mmap_size=1048576; select * from t; pragma "
					  "wal_checkpoint(truncate);"));
	sqlite3_close(b);
	return sqlite3_close(a);
}
static int t_cloexec(void)
{
	int fd = file_with("cloexec", "x");
	int d = fcntl(fd, F_DUPFD_CLOEXEC, 100);
	NEED(d >= 100 && (fcntl(d, F_GETFD) & FD_CLOEXEC));
	close(d);
	return close(fd);
}

#define T(f) {#f, f}
static const struct {
	const char *name;
	int (*run)(void);
} tests[] = {
    T(t_getpath),
    T(t_fullfsync),
    T(t_preallocate),
    T(t_punchhole),
    T(t_nocache),
    T(t_lock),
    T(t_ofdlock),
    T(t_flock),
    T(t_clonefile),
    T(t_copyfile),
    T(t_swap),
    T(t_xattr),
    T(t_bulk),
    T(t_dir),
    T(t_times),
    T(t_statfs),
    T(t_mkstemp),
    T(t_protection),
    T(t_aio),
    T(t_vectors),
    T(t_symlink),
    T(t_at),
    T(t_fsevents_paths),
    T(t_cloexec),
    T(t_kq_timer),
    T(t_kq_user),
    T(t_kq_vnode),
    T(t_kq_dir),
    T(t_kq_proc),
    T(t_kq_signal),
    T(t_kq_eof),
    T(t_select),
    T(t_tcp4),
    T(t_tcp6),
    T(t_sockopts),
    T(t_refused),
    T(t_connectx),
    T(t_udp),
    T(t_unix),
    T(t_unix_path),
    T(t_sendfile),
    T(t_resolve),
    T(t_interfaces),
    T(t_mutexes),
    T(t_contention),
    T(t_condition),
    T(t_attributes),
    T(t_realtime),
    T(t_clocks),
    T(t_named_semaphore),
    T(t_shared_memory),
    T(t_signals),
    T(t_timer_signal),
    T(t_backtrace),
    T(t_sysctls),
    T(t_debugged),
    T(t_task_info),
    T(t_cpu_info),
    T(t_cpu_time),
    T(t_thread_policy),
    T(t_limits),
    T(t_memory_left),
    T(t_random),
    T(t_names),
    T(t_wait_status),
    T(t_notify),
    T(t_dispatch_file),
    T(t_dispatch_io),
    T(t_dispatch_many),
    T(t_memorystatus),
    T(t_dispatch_memory),
    T(t_tagged_memory),
    T(t_coordinator),
    T(t_file_manager),
    T(t_defaults),
    T(t_session),
    T(t_sqlite_wal),
};

struct job {
	int (*run)(void);
	char detail[160];
	_Atomic int state;
}; /* state: 0 running, 1 ok, 2 failed, 3 crashed */

static void crashed(int s)
{
	if (!guarded) {
		signal(s, SIG_DFL);
		return;
	}
	siglongjmp(escape, s);
}

static void *worker(void *p)
{
	struct job *j = p;
	why = j->detail;
	guarded = 1;
	int s = sigsetjmp(escape, 1);
	@autoreleasepool {
		if (s) {
			snprintf(j->detail, 160, "signal %d", s);
			j->state = 3;
		} else
			j->state = j->run() ? 2 : 1;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	const char *home = getenv("HOME");
	char out[1024];
	snprintf(out, sizeof out, "%s/Documents/app-idioms.txt", home ?: "/tmp");
	if (argc < 2)
		freopen(out, "w", stdout);
	snprintf(dir, sizeof dir, "%s/tmp/idioms", home ?: "/tmp");
	mkdir(dir, 0755);
	int crashes[] = {SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGSYS, SIGFPE, SIGTRAP};
	for (int i = 0; i < 7; i++)
		signal(crashes[i], crashed);
	signal(SIGPIPE, SIG_IGN);
	int failed = 0, count = sizeof tests / sizeof *tests;
	for (int i = 0; i < count; i++) {
		struct job *j = calloc(1, sizeof *j);
		j->run = tests[i].run;
		uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
		pthread_t t;
		pthread_create(&t, NULL, worker, j);
		for (int k = 0; k < 1500 && !j->state; k++)
			usleep(10000);
		static const char *names[] = {"HUNG", "ok", "FAILED", "CRASHED"};
		failed += j->state != 1;
		printf("%-20s %-8s %5llu ms  %s\n", tests[i].name + 2, names[j->state],
		       (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start) / 1000000, j->detail);
		fflush(stdout);
	}
	printf("done, %d of %d failed\n", failed, count);
	fflush(stdout);
	return failed;
}
