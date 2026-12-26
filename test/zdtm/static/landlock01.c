#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that tasks sharing a Landlock domain still share it after C/R";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

/* linux/landlock.h is missing on older distros */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_restrict_self  446
#endif

#define LL_CREATE_RULESET_VERSION 1
#define LL_SCOPE_SIGNAL		  (1ULL << 1)
/* The first ABI version with scopes */
#define LL_ABI_SCOPED 6

struct ll_ruleset_attr {
	uint64_t handled_access_fs;
	uint64_t handled_access_net;
	uint64_t scoped;
};

static int ready[2], go[2];

/* Only allow sending signals to tasks in the same domain */
static int sandbox(void)
{
	struct ll_ruleset_attr attr = { .scoped = LL_SCOPE_SIGNAL };
	int ruleset;

	ruleset = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
	if (ruleset < 0) {
		pr_perror("landlock_create_ruleset");
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
		pr_perror("PR_SET_NO_NEW_PRIVS");
		return -1;
	}
	if (syscall(__NR_landlock_restrict_self, ruleset, 0)) {
		pr_perror("landlock_restrict_self");
		return -1;
	}
	close(ruleset);
	return 0;
}

static int check_signals(const char *name, pid_t peer, pid_t outsider)
{
	int ret = 0;

	if (kill(peer, 0)) {
		pr_perror("%s can't signal a task from its own domain", name);
		ret = -1;
	}
	if (!kill(outsider, 0)) {
		pr_err("%s can signal a task from another domain\n", name);
		ret = -1;
	} else if (errno != EPERM) {
		pr_perror("%s got the wrong error for a task from another domain", name);
		ret = -1;
	}
	return ret;
}

/* Tell the parent we're ready and wait until it closes its end of the pipe */
static int wait_cr(void)
{
	char c = 0;

	if (write(ready[1], &c, 1) != 1) {
		pr_perror("write");
		return -1;
	}
	close(ready[1]);
	if (read(go[0], &c, 1) != 0) {
		pr_perror("read");
		return -1;
	}
	return 0;
}

static int run_member(const char *name, pid_t peer, pid_t outsider)
{
	if (check_signals(name, peer, outsider) || wait_cr())
		return 1;
	return check_signals(name, peer, outsider) ? 2 : 0;
}

/* Sandbox ourselves and fork, so that both tasks are in one domain */
static int run_domain(pid_t outsider)
{
	int ret, status;
	pid_t pid;

	if (sandbox())
		return 1;
	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0)
		_exit(run_member("The child", getppid(), outsider));

	ret = run_member("The parent", pid, outsider);
	/* Let the child see EOF if we failed before C/R */
	close(ready[1]);
	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("waitpid");
		return 1;
	}
	if (!WIFEXITED(status))
		return 1;
	return ret ? ret : WEXITSTATUS(status);
}

static pid_t start(pid_t outsider, int nr_ready)
{
	pid_t pid = fork();
	char c;

	if (pid < 0) {
		pr_perror("fork");
		return -1;
	}
	if (pid == 0) {
		close(ready[0]);
		close(go[1]);
		if (outsider)
			_exit(run_domain(outsider));
		/* The outsider has the same rules, but its own domain */
		_exit(sandbox() || wait_cr());
	}
	while (nr_ready--) {
		if (read(ready[0], &c, 1) != 1) {
			pr_err("A sandboxed task isn't ready\n");
			return -1;
		}
	}
	return pid;
}

int main(int argc, char **argv)
{
	int status, outsider_status;
	pid_t outsider, pid;

	test_init(argc, argv);

	if (syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION) < LL_ABI_SCOPED) {
		skip("Landlock scopes aren't available");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	if (pipe(ready) || pipe(go)) {
		pr_perror("pipe");
		return 1;
	}

	outsider = start(0, 1);
	if (outsider < 0)
		return 1;
	pid = start(outsider, 2);
	if (pid < 0)
		return 1;

	test_daemon();
	test_waitsig();

	/* The outsider may exit first, but its pid stays valid until it's reaped */
	close(go[1]);
	if (waitpid(pid, &status, 0) != pid || waitpid(outsider, &outsider_status, 0) != outsider) {
		pr_perror("waitpid");
		return 1;
	}
	if (status || outsider_status) {
		fail("The domains weren't restored, status %#x, outsider %#x", status, outsider_status);
		return 1;
	}

	pass();
	return 0;
}
