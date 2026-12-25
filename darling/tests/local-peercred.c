// LOCAL_PEERCRED and getpeereid() name the user of the process at the other end of a UNIX socket.
//
// Cases (each prints PASS or FAIL, exit status is 1 if any failed):
//  pair:    both ends in this process.
//  accept:  the server sees the user of a client in another process.
//  connect: the client sees the user of the server.
//  short:   a short buffer gets the first bytes, and a TCP socket still has its own option of that number.
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *name, const char *what)
{
	printf("%s: %s: %s\n", ok ? "PASS" : "FAIL", name, what);
	fflush(stdout);
	failures += !ok;
}

static int is_me(int fd)
{
	struct xucred peer;
	socklen_t length = sizeof(peer);
	uid_t uid = 12345;
	gid_t gid = 12345;

	memset(&peer, 0xff, sizeof(peer));
	return getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &peer, &length) == 0 && length == sizeof(peer) &&
	       peer.cr_version == XUCRED_VERSION && peer.cr_uid == geteuid() && peer.cr_ngroups >= 1 &&
	       peer.cr_groups[0] == getegid() && getpeereid(fd, &uid, &gid) == 0 && uid == geteuid() && gid == getegid();
}

int main(void)
{
	struct sockaddr_un address = {.sun_family = AF_UNIX};
	int pair[2], listener = socket(AF_UNIX, SOCK_STREAM, 0), peer, tcp = socket(AF_INET, SOCK_STREAM, 0);
	int status = 0, no_delay = 1;
	unsigned int version = 99;
	socklen_t length = sizeof(version);
	pid_t child;
	char byte = 0;

	if (geteuid() == 0)
		printf("NOTE: run this as another user than root to tell the answers apart\n");
	socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
	check(is_me(pair[0]) && is_me(pair[1]), "pair", "the user of this process");

	snprintf(address.sun_path, sizeof(address.sun_path), "/tmp/local-peercred.%d", getpid());
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1) != 0) {
		perror("listen");
		return 2;
	}
	child = fork();
	if (child == 0) {
		int client = socket(AF_UNIX, SOCK_STREAM, 0);

		if (connect(client, (struct sockaddr *)&address, sizeof(address)) != 0)
			_exit(2);
		status = !is_me(client);
		read(client, &byte, 1);
		_exit(status);
	}
	peer = accept(listener, NULL, NULL);
	check(is_me(peer), "accept", "the user of the client");
	if (write(peer, "x", 1) != 1)
		perror("write");
	waitpid(child, &status, 0);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "connect", "the user of the server");
	unlink(address.sun_path);

	check(getsockopt(pair[0], SOL_LOCAL, LOCAL_PEERCRED, &version, &length) == 0 && length == sizeof(version) &&
	      version == XUCRED_VERSION, "short", "the version alone");
	length = sizeof(no_delay);
	check(getsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, &no_delay, &length) == 0 && no_delay == 0, "short", "TCP_NODELAY");
	printf("%s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
