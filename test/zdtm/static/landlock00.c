#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a Landlock sandbox survives C/R";
const char *test_author = "Mallika Suri <whoismallika@gmail.com>";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/* linux/landlock.h is missing on older distros */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule	     445
#define __NR_landlock_restrict_self  446
#endif

#define LL_CREATE_RULESET_VERSION 1
#define LL_RULE_PATH_BENEATH	  1
#define LL_ACCESS_FS_READ_FILE	  (1ULL << 2)

struct ll_ruleset_attr {
	uint64_t handled_access_fs;
};

struct ll_path_beneath_attr {
	uint64_t allowed_access;
	int32_t parent_fd;
} __attribute__((packed));

static char allowed_dir[PATH_MAX], allowed[PATH_MAX], denied[PATH_MAX];

static int create_file(const char *path)
{
	int fd = open(path, O_CREAT | O_WRONLY, 0644);

	if (fd < 0) {
		pr_perror("Can't create %s", path);
		return -1;
	}
	close(fd);
	return 0;
}

/* Returns 0 if the file can be read, or an errno */
static int try_read(const char *path)
{
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return errno;
	close(fd);
	return 0;
}

/* Only allow reading files from allowed_dir */
static int sandbox(void)
{
	struct ll_ruleset_attr attr = { .handled_access_fs = LL_ACCESS_FS_READ_FILE };
	struct ll_path_beneath_attr rule = { .allowed_access = LL_ACCESS_FS_READ_FILE };
	int ruleset;

	ruleset = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
	if (ruleset < 0) {
		pr_perror("landlock_create_ruleset");
		return -1;
	}
	rule.parent_fd = open(allowed_dir, O_PATH | O_DIRECTORY);
	if (rule.parent_fd < 0) {
		pr_perror("Can't open %s", allowed_dir);
		return -1;
	}
	if (syscall(__NR_landlock_add_rule, ruleset, LL_RULE_PATH_BENEATH, &rule, 0)) {
		pr_perror("landlock_add_rule");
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
	close(rule.parent_fd);
	close(ruleset);
	return 0;
}

static int check_sandbox(void)
{
	int ret;

	ret = try_read(allowed);
	if (ret) {
		errno = ret;
		pr_perror("The sandboxed task can't read %s", allowed);
		return -1;
	}
	ret = try_read(denied);
	if (ret != EACCES) {
		errno = ret;
		pr_perror("The sandboxed task got the wrong result for %s", denied);
		return -1;
	}
	return 0;
}

static int child(int ready, int go)
{
	char c = 0;

	if (sandbox() || check_sandbox())
		return 1;
	if (write(ready, &c, 1) != 1 || read(go, &c, 1) != 1)
		return 1;
	return check_sandbox() ? 2 : 0;
}

int main(int argc, char **argv)
{
	int ready[2], go[2], status, ret;
	pid_t pid;
	char c = 0;

	test_init(argc, argv);

	if (syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION) < 0) {
		skip("Landlock isn't available");
		test_daemon();
		test_waitsig();
		pass();
		return 0;
	}

	ssprintf(allowed_dir, "%s/allowed", dirname);
	ssprintf(allowed, "%s/file", allowed_dir);
	ssprintf(denied, "%s/denied", dirname);
	if (mkdir(dirname, 0755) || mkdir(allowed_dir, 0755)) {
		pr_perror("mkdir");
		return 1;
	}
	if (create_file(allowed) || create_file(denied))
		return 1;

	if (pipe(ready) || pipe(go)) {
		pr_perror("pipe");
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		close(ready[0]);
		close(go[1]);
		_exit(child(ready[1], go[0]));
	}
	close(ready[1]);
	close(go[0]);
	if (read(ready[0], &c, 1) != 1) {
		pr_err("The child couldn't sandbox itself\n");
		return 1;
	}

	test_daemon();
	test_waitsig();

	/* This task has no sandbox and shouldn't get one */
	ret = try_read(denied);
	if (ret) {
		errno = ret;
		fail("The task without a sandbox can't read %s", denied);
		return 1;
	}
	if (write(go[1], &c, 1) != 1 || waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't check the child");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("The sandbox wasn't restored, child status %#x", status);
		return 1;
	}

	pass();
	return 0;
}
