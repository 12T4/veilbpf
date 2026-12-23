#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/signalfd.h>
#include <sys/poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>

#include "veilbpf.h"

/* loader.c */
void loader_cleanup_pins(const char *dir);

struct task_info {
	unsigned int pid;
	unsigned int ppid;
	char comm[COMM_LEN];
};

static int read_small_file(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, sz - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = 0;
	return (int)n;
}

static int is_numeric(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (!isdigit((unsigned char)*s))
			return 0;
	return 1;
}

static int task_cmp(const void *a, const void *b)
{
	const struct task_info *ta = a, *tb = b;

	if (ta->pid < tb->pid)
		return -1;
	if (ta->pid > tb->pid)
		return 1;
	return 0;
}

static int task_find(const struct task_info *tasks, int n, unsigned int pid)
{
	int lo = 0, hi = n - 1;

	while (lo <= hi) {
		int mid = (lo + hi) / 2;

		if (tasks[mid].pid == pid)
			return mid;
		if (tasks[mid].pid < pid)
			lo = mid + 1;
		else
			hi = mid - 1;
	}
	return -1;
}

/*
 * Resolve the PID set to hide:
 *   - configured hide_pid values
 *   - processes whose comm matches a configured hide_comm value
 *   - if hide_children: all descendants of those processes
 *   - the daemon itself when hide_self is enabled
 * Returns count.
 */
static int resolve_pids(const struct veilbpf_config *cfg, unsigned int *out, int max)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	struct task_info *tasks = NULL;
	unsigned char *mark = NULL;
	int n = 0, cap = 0, count = 0;
	int self_pid = (int)getpid();

	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		unsigned int pid;
		char path[64], buf[512], *rp;
		struct task_info ti = {};

		if (!is_numeric(de->d_name))
			continue;
		pid = (unsigned int)strtoul(de->d_name, NULL, 10);
		if (!pid)
			continue;
		if (n == cap) {
			int ncap = cap ? cap * 2 : 512;
			struct task_info *nt = realloc(tasks, ncap * sizeof(*nt));

			if (!nt)
				break;
			tasks = nt;
			cap = ncap;
		}
		ti.pid = pid;
		snprintf(path, sizeof(path), "/proc/%u/comm", pid);
		if (read_small_file(path, buf, sizeof(buf)) > 0)
			snprintf(ti.comm, sizeof(ti.comm), "%s", buf);
		snprintf(path, sizeof(path), "/proc/%u/stat", pid);
		if (read_small_file(path, buf, sizeof(buf)) > 0) {
			rp = strrchr(buf, ')');
			if (rp && rp[1] == ' ') {
				char st;
				int ppid = 0;

				if (sscanf(rp + 2, "%c %d", &st, &ppid) == 2 && ppid > 0)
					ti.ppid = (unsigned int)ppid;
			}
		}
		tasks[n++] = ti;
	}
	closedir(d);
	if (!n) {
		free(tasks);
		return 0;
	}
	qsort(tasks, n, sizeof(*tasks), task_cmp);
	mark = calloc(n, 1);
	if (!mark) {
		free(tasks);
		return 0;
	}
	for (int i = 0; i < n; i++) {
		for (int j = 0; j < cfg->npids; j++)
			if (tasks[i].pid == cfg->pids[j])
				mark[i] = 1;
		for (int j = 0; j < cfg->ncomms; j++)
			if (tasks[i].comm[0] && !strcmp(tasks[i].comm, cfg->comms[j]))
				mark[i] = 1;
	}
	if (cfg->hide_children) {
		int changed = 1, passes = 0;

		while (changed && passes++ < 64) {
			changed = 0;
			for (int i = 0; i < n; i++) {
				int pi;

				if (mark[i] || !tasks[i].ppid)
					continue;
				pi = task_find(tasks, n, tasks[i].ppid);
				if (pi >= 0 && mark[pi]) {
					mark[i] = 1;
					changed = 1;
				}
			}
		}
	}
	for (int i = 0; i < n && count < max; i++)
		if (mark[i])
			out[count++] = tasks[i].pid;
	if (cfg->hide_self && count < max) {
		int found = 0;

		for (int i = 0; i < count; i++)
			if (out[i] == (unsigned int)self_pid)
				found = 1;
		if (!found)
			out[count++] = (unsigned int)self_pid;
	}
	free(mark);
	free(tasks);
	return count;
}

static void log_summary(const struct veilbpf_loader *ld,
			const struct veilbpf_config *cfg, int npids)
{
	fprintf(stderr,
		"veilbpf: active: pids=%d comms=%d names=%d ports=%d lsm=%s variant=%s pin=%s\n",
		npids, cfg->ncomms, cfg->nnames, cfg->nports,
		loader_lsm_active(ld) ? "on" : "off",
		loader_variant(ld),
		cfg->pin ? "on" : "off");
}

static int write_pidfile(void)
{
	char buf[32];
	int fd = open(VEILBPF_PIDFILE, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	int len;

	if (fd < 0)
		return -1;
	len = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	if (write(fd, buf, len) != len) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static pid_t read_pidfile(void)
{
	char buf[32];

	if (read_small_file(VEILBPF_PIDFILE, buf, sizeof(buf)) <= 0)
		return -1;
	return (pid_t)strtol(buf, NULL, 10);
}

/* like kill(pid, 0) but treats an unreaped zombie as dead (a daemon started
 * from the same shell is a child of that shell until it is reaped) */
static int pid_running(pid_t pid)
{
	char path[64], buf[512];
	int fd;
	ssize_t n;
	char *rp;

	if (pid <= 0 || kill(pid, 0) != 0)
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 1;
	buf[n] = 0;
	rp = strrchr(buf, ')');
	if (rp && rp[1] == ' ' && rp[2] == 'Z')
		return 0;
	return 1;
}

int cmd_daemon(const char *conf_path, bool force_legacy, bool no_lsm,
	       bool no_pin, bool verbose)
{
	struct veilbpf_config cfg;
	struct veilbpf_loader *ld;
	sigset_t mask;
	int sfd, ret = 0, npids = 0;
	unsigned int pids[MAX_RESOLVED];

	if (geteuid() != 0) {
		fprintf(stderr, "veilbpf: must run as root\n");
		return 1;
	}
	if (cfg_load(&cfg, conf_path) != 0) {
		if (errno == ENOENT) {
			fprintf(stderr, "veilbpf: config %s not found, using defaults\n",
				conf_path);
			cfg_defaults(&cfg);
		} else {
			fprintf(stderr, "veilbpf: cannot parse %s: %s\n", conf_path,
				strerror(errno));
			return 1;
		}
	}
	if (no_pin)
		cfg.pin = 0;

	{
		pid_t old = read_pidfile();

		if (old > 0 && old != getpid() && pid_running(old)) {
			fprintf(stderr, "veilbpf: already running (pid %d)\n", (int)old);
			return 1;
		}
		unlink(VEILBPF_PIDFILE);
	}

	ld = loader_create(&cfg, force_legacy, no_lsm, verbose);
	if (!ld)
		return 1;

	/* initial exact pids from config (daemon loop refines with comm/children) */
	npids = resolve_pids(&cfg, pids, MAX_RESOLVED);
	loader_update_pids(ld, pids, npids);
	write_pidfile();
	log_summary(ld, &cfg, npids);

	sigemptyset(&mask);
	sigaddset(&mask, SIGHUP);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	if (sigprocmask(SIG_BLOCK, &mask, NULL) != 0) {
		perror("sigprocmask");
		loader_destroy(ld);
		unlink(VEILBPF_PIDFILE);
		return 1;
	}
	sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
	if (sfd < 0) {
		perror("signalfd");
		loader_destroy(ld);
		unlink(VEILBPF_PIDFILE);
		return 1;
	}

	for (;;) {
		struct pollfd pfd = { .fd = sfd, .events = POLLIN };
		int pr;

		npids = resolve_pids(&cfg, pids, MAX_RESOLVED);
		loader_update_pids(ld, pids, npids);

		pr = poll(&pfd, 1, 500);
		if (pr > 0 && (pfd.revents & POLLIN)) {
			struct signalfd_siginfo si;

			while (read(sfd, &si, sizeof(si)) == sizeof(si)) {
				if (si.ssi_signo == SIGHUP) {
					struct veilbpf_config ncfg;
					int r = cfg_load(&ncfg, conf_path);

					if (r != 0) {
						fprintf(stderr, "veilbpf: reload failed: %s\n",
							strerror(errno));
						continue;
					}
					if (cfg.pin == 0)
						ncfg.pin = 0;
					if (loader_apply_config(ld, &ncfg) != 0) {
						fprintf(stderr, "veilbpf: apply failed\n");
						continue;
					}
					cfg = ncfg;
					npids = resolve_pids(&cfg, pids, MAX_RESOLVED);
					loader_update_pids(ld, pids, npids);
					fprintf(stderr, "veilbpf: reloaded %s\n", conf_path);
					log_summary(ld, &cfg, npids);
				} else {
					goto out;
				}
			}
		}
	}
out:
	close(sfd);
	loader_destroy(ld);
	unlink(VEILBPF_PIDFILE);
	return ret;
}

int cmd_stop(void)
{
	pid_t pid = read_pidfile();
	int alive = 0;

	if (pid_running(pid)) {
		int i;

		if (kill(pid, SIGTERM) != 0) {
			fprintf(stderr, "veilbpf: kill %d: %s\n", (int)pid, strerror(errno));
			return 1;
		}
		for (i = 0; i < 50; i++) {
			if (!pid_running(pid))
				break;
			usleep(100000);
		}
		if (i >= 50) {
			fprintf(stderr, "veilbpf: daemon %d did not exit\n", (int)pid);
			return 1;
		}
		printf("veilbpf: stopped (pid %d)\n", (int)pid);
		alive = 1;
	} else {
		printf("veilbpf: not running\n");
	}
	/* make sure stale pinned objects from a crashed daemon are removed */
	loader_cleanup_pins("/sys/fs/bpf/veilbpf");
	unlink(VEILBPF_PIDFILE);
	(void)alive;
	return 0;
}

static int bpf_obj_get_path(const char *path)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.pathname = (__u64)(uintptr_t)path;
	return (int)syscall(__NR_bpf, BPF_OBJ_GET, &attr, sizeof(attr));
}

int cmd_status(const char *conf_path)
{
	struct veilbpf_config cfg;
	pid_t pid = read_pidfile();
	int alive = pid_running(pid);
	int sfd;
	char spath[PATH_MAX];
	const char *pins[] = {
		"kprobe_getdents64", "kretprobe_getdents64",
		"kretprobe_getdents64_2", "kretprobe_getdents64_3",
		"kprobe_read", "kretprobe_read",
		"kretprobe_read_2", "kretprobe_read_3", "kretprobe_read_4",
		"kprobe_recvfrom", "kretprobe_recvfrom",
		"kprobe_recvmsg", "kretprobe_recvmsg",
		"lsm_file_open", "lsm_inode_getattr", NULL
	};

	printf("veilbpf %s status\n", VEILBPF_VERSION);
	if (alive)
		printf("  daemon:   running (pid %d)\n", (int)pid);
	else
		printf("  daemon:   not running\n");
	printf("  pins:     ");
	{
		int np = 0;

		for (int i = 0; pins[i]; i++) {
			snprintf(spath, sizeof(spath), "%s/%s", VEILBPF_PIN_DIR, pins[i]);
			if (access(spath, F_OK) == 0)
				np++;
		}
		printf("%d probe links pinned in %s\n", np, VEILBPF_PIN_DIR);
	}
	if (cfg_load(&cfg, conf_path) == 0) {
		printf("  config:   %d pids, %d comms, %d names, %d ports (hide_children=%d hide_self=%d)\n",
		       cfg.npids, cfg.ncomms, cfg.nnames, cfg.nports,
		       cfg.hide_children, cfg.hide_self);
	} else {
		printf("  config:   %s not readable\n", conf_path);
	}
	snprintf(spath, sizeof(spath), "%s/stats", VEILBPF_PIN_DIR);
	sfd = bpf_obj_get_path(spath);
	if (sfd >= 0) {
		__u64 v[STATS_COUNT] = {};
		__u32 i;

		for (i = 0; i < STATS_COUNT; i++)
			bpf_map_lookup_elem(sfd, &i, &v[i]);
		close(sfd);
		printf("  getdents: pid_match=%llu name_match=%llu no_prev=%llu wrfail=%llu trunc=%llu\n",
		       (unsigned long long)v[3], (unsigned long long)v[5],
		       (unsigned long long)v[6], (unsigned long long)v[4],
		       (unsigned long long)v[7]);
		printf("  read:     lines=%llu bytes=%llu wrfail=%llu trunc=%llu\n",
		       (unsigned long long)v[11], (unsigned long long)v[13],
		       (unsigned long long)v[12], (unsigned long long)v[14]);
		printf("  netlink:  match=%llu skip=%llu wrfail=%llu trunc=%llu\n",
		       (unsigned long long)v[19], (unsigned long long)v[21],
		       (unsigned long long)v[20], (unsigned long long)v[22]);
		printf("  tailfail=%llu\n", (unsigned long long)v[23]);
	} else if (alive) {
		printf("  stats:    pinned stats map not found (%s)\n", spath);
	}
	return 0;
}
