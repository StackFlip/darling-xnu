// A crash must not wait for a crash handler of the host, and the core size limit must read as on macOS.
//
// Cases (each prints PASS or FAIL, exit status is 1 if any failed):
//  start:  a process starts with a soft limit of 0, under a hard limit that is not 0.
//  crash:  a child that reserves 64 GiB and crashes is gone within half a second, without a core file.
//  zero:   setrlimit() to 0 reads back as 0, also for the hard limit.
//  raise:  the soft limit can be raised to the hard limit and lowered to other values.
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *name, const char *what)
{
	printf("%s: %s: %s\n", ok ? "PASS" : "FAIL", name, what);
	fflush(stdout);
	failures += !ok;
}

static int sets(rlim_t soft, rlim_t hard)
{
	struct rlimit limit = {soft, hard}, now;

	return setrlimit(RLIMIT_CORE, &limit) == 0 && getrlimit(RLIMIT_CORE, &now) == 0 &&
	       now.rlim_cur == soft && now.rlim_max == hard;
}

static void check_in_child(rlim_t soft, rlim_t hard, const char *name, const char *what)
{
	int status = 0;
	pid_t child = fork();

	if (child == 0)
		_exit(!sets(soft, hard));
	waitpid(child, &status, 0);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, name, what);
}

int main(void)
{
	struct rlimit limit;
	struct timeval start, end;
	double seconds;
	int status = 0;
	pid_t child;

	getrlimit(RLIMIT_CORE, &limit);
	printf("NOTE: start: %llu %llu\n", (unsigned long long)limit.rlim_cur, (unsigned long long)limit.rlim_max);
	check(limit.rlim_cur == 0 && limit.rlim_max != 0, "start", "soft limit 0 under a hard limit");

	gettimeofday(&start, NULL);
	child = fork();
	if (child == 0) {
		size_t gib = (size_t)1 << 30;
		char *memory = mmap(NULL, 64 * gib, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);

		if (memory == MAP_FAILED)
			_exit(1);
		for (size_t i = 0; i < 64; i++)
			memory[i * gib] = 1;
		signal(SIGSEGV, SIG_DFL);
		raise(SIGSEGV);
		_exit(2);
	}
	waitpid(child, &status, 0);
	gettimeofday(&end, NULL);
	seconds = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_usec - start.tv_usec) / 1e6;
	printf("NOTE: crash: %.2f s\n", seconds);
	check(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV && seconds < 0.5, "crash", "a big process is gone at once");
	check(WIFSIGNALED(status) && !WCOREDUMP(status), "crash", "no core file");

	check_in_child(0, limit.rlim_max, "zero", "a soft limit of 0");
	check_in_child(0, 0, "zero", "a hard limit of 0");
	check_in_child(limit.rlim_max, limit.rlim_max, "raise", "up to the hard limit");
	check_in_child(4096, limit.rlim_max, "raise", "to 4096");
	printf("%s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
