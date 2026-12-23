#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <dirent.h>
#include <glob.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/vfs.h>
#include <zlib.h>

#include "veilbpf.h"

void loader_cleanup_pins(const char *dir);
static int lsm_current(char *out, size_t outsz, bool *has_bpf);

static int run_cmd(const char *const argv[])
{
	pid_t p = fork();

	if (p < 0)
		return -1;
	if (p == 0) {
		execvp(argv[0], (char *const *)argv);
		_exit(127);
	}
	{
		int st;

		if (waitpid(p, &st, 0) < 0)
			return -1;
		return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
	}
}

static int mkdir_p(const char *dir)
{
	char tmp[PATH_MAX];
	size_t len;

	snprintf(tmp, sizeof(tmp), "%s", dir);
	len = strlen(tmp);
	while (len > 1 && tmp[len - 1] == '/')
		tmp[--len] = 0;
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = 0;
			if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
				return -1;
			*p = '/';
		}
	}
	if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static int copy_file(const char *src, const char *dst, mode_t mode)
{
	int in = open(src, O_RDONLY | O_CLOEXEC), out;
	char buf[8192];
	ssize_t n;

	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		ssize_t off = 0;

		while (off < n) {
			ssize_t w = write(out, buf + off, n - off);

			if (w < 0) {
				close(in);
				close(out);
				return -1;
			}
			off += w;
		}
	}
	close(in);
	close(out);
	chmod(dst, mode);
	return 0;
}

static int have_systemd(void)
{
	struct stat st;

	return stat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode);
}

static const char *unit_template =
"[Unit]\n"
"Description=veilbpf visibility daemon\n"
"After=local-fs.target systemd-udevd.service\n"
"\n"
"[Service]\n"
"Type=simple\n"
"ExecStart=/usr/local/sbin/veilbpf daemon --config /etc/veilbpf/veilbpf.conf\n"
"Restart=always\n"
"RestartSec=2\n"
"\n"
"[Install]\n"
"WantedBy=multi-user.target\n";

int cmd_install(const char *conf_src)
{
	char self[PATH_MAX], bin[PATH_MAX];
	ssize_t n;

	if (geteuid() != 0) {
		fprintf(stderr, "veilbpf: must run as root\n");
		return 1;
	}
	n = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (n < 0) {
		perror("readlink /proc/self/exe");
		return 1;
	}
	self[n] = 0;

	if (mkdir_p("/etc/veilbpf") != 0 || mkdir_p("/usr/local/sbin") != 0) {
		perror("mkdir");
		return 1;
	}
	if (conf_src) {
		if (copy_file(conf_src, VEILBPF_CONF_DEFAULT, 0644) != 0) {
			fprintf(stderr, "veilbpf: cannot copy %s: %s\n", conf_src,
				strerror(errno));
			return 1;
		}
		printf("installed config %s\n", VEILBPF_CONF_DEFAULT);
	} else {
		int r = cfg_write_template(VEILBPF_CONF_DEFAULT);

		if (r == 1)
			printf("kept existing %s\n", VEILBPF_CONF_DEFAULT);
		else if (r < 0) {
			fprintf(stderr, "veilbpf: cannot write config: %s\n", strerror(errno));
			return 1;
		} else {
			printf("wrote template config %s\n", VEILBPF_CONF_DEFAULT);
		}
	}

	snprintf(bin, sizeof(bin), "%s/veilbpf", VEILBPF_BINDIR);
	if (copy_file(self, bin, 0755) != 0) {
		fprintf(stderr, "veilbpf: cannot install %s: %s\n", bin, strerror(errno));
		return 1;
	}
	printf("installed %s\n", bin);

	{
		FILE *f = fopen(VEILBPF_UNIT_PATH, "w");

		if (!f) {
			fprintf(stderr, "veilbpf: cannot write %s: %s\n", VEILBPF_UNIT_PATH,
				strerror(errno));
			return 1;
		}
		fputs(unit_template, f);
		fclose(f);
		chmod(VEILBPF_UNIT_PATH, 0644);
		printf("wrote %s\n", VEILBPF_UNIT_PATH);
	}

	if (!have_systemd()) {
		printf("systemd not detected; start manually: %s daemon --config %s\n",
		       bin, VEILBPF_CONF_DEFAULT);
		return 0;
	}
	{
		static const char *const reload[] = { "systemctl", "daemon-reload", NULL };
		static const char *const enable[] = { "systemctl", "enable", "veilbpf.service", NULL };
		static const char *const restart[] = { "systemctl", "restart", "veilbpf.service", NULL };
		static const char *const active[] = { "systemctl", "is-active", "--quiet", "veilbpf.service", NULL };

		run_cmd(reload);
		if (run_cmd(enable) != 0) {
			fprintf(stderr, "veilbpf: systemctl enable failed\n");
			return 1;
		}
		sleep(1);
		run_cmd(restart);
		sleep(1);
		if (run_cmd(active) == 0)
			printf("service veilbpf.service is active\n");
		else
			fprintf(stderr, "veilbpf: service failed to become active (check journalctl -u veilbpf)\n");
	}
	{
		char lcur[512] = {};
		bool bpf_on = false;

		lsm_current(lcur, sizeof(lcur), &bpf_on);
		if (bpf_on)
			printf("BPF LSM is active: direct /proc/<pid> and hidden file paths are hidden\n");
		else
			printf("\nTip: to also hide direct /proc/<pid> access and hidden file paths, run:\n"
			       "  veilbpf lsm-enable   (enables BPF LSM at boot; requires reboot)\n");
	}
	return 0;
}

static int restore_grub(void)
{
	struct stat st;

	if (stat("/etc/default/grub.veilbpf.bak", &st) == 0) {
		if (copy_file("/etc/default/grub.veilbpf.bak", "/etc/default/grub", 0644) != 0)
			return -1;
		return 0;
	}
	return 1;
}

static int rerun_update_grub(void)
{
	if (access("/usr/sbin/update-grub", X_OK) == 0 ||
	    access("/sbin/update-grub", X_OK) == 0) {
		static const char *const cmd[] = { "update-grub", NULL };

		return run_cmd(cmd);
	}
	if (access("/usr/sbin/grub2-mkconfig", X_OK) == 0 ||
	    access("/sbin/grub2-mkconfig", X_OK) == 0 ||
	    access("/usr/bin/grub2-mkconfig", X_OK) == 0) {
		const char *candidates[] = {
			"/boot/grub2/grub.cfg",
			"/boot/grub2-efi/grub.cfg",
			"/boot/efi/EFI/redhat/grub.cfg",
			"/boot/efi/EFI/centos/grub.cfg",
			"/boot/efi/EFI/rocky/grub.cfg",
			"/boot/efi/EFI/almalinux/grub.cfg",
			"/boot/efi/EFI/ubuntu/grub.cfg",
			"/boot/grub/grub.cfg",
			NULL
		};
		const char *cfg = NULL;
		struct stat st;
		const char *cmd[4];
		char outarg[PATH_MAX + 8];

		for (int i = 0; candidates[i]; i++) {
			if (stat(candidates[i], &st) == 0) {
				cfg = candidates[i];
				break;
			}
		}
		if (cfg) {
			snprintf(outarg, sizeof(outarg), "%s", cfg);
		} else if (stat("/boot/grub/grub.cfg", &st) == 0) {
			snprintf(outarg, sizeof(outarg), "/boot/grub/grub.cfg");
		} else {
			fprintf(stderr, "veilbpf: cannot locate grub.cfg\n");
			return -1;
		}
		cmd[0] = "grub2-mkconfig";
		cmd[1] = "-o";
		cmd[2] = outarg;
		cmd[3] = NULL;
		return run_cmd(cmd);
	}
	fprintf(stderr, "veilbpf: neither update-grub nor grub2-mkconfig found\n");
	return -1;
}

static int lsm_current(char *out, size_t outsz, bool *has_bpf)
{
	char buf[512];
	FILE *f = fopen("/sys/kernel/security/lsm", "r");
	size_t len = 0;
	char *save = NULL;

	*has_bpf = false;
	if (outsz)
		out[0] = 0;
	if (!f)
		return -1;
	if (fgets(buf, sizeof(buf), f)) {
		char *p;

		buf[strcspn(buf, "\r\n")] = 0;
		for (p = strtok_r(buf, ",", &save); p; p = strtok_r(NULL, ",", &save)) {
			if (!strcmp(p, "capability"))
				continue;
			if (!strcmp(p, "bpf")) {
				*has_bpf = true;
				continue;
			}
			if (len + strlen(p) + 2 < outsz)
				len += snprintf(out + len, outsz - len, "%s%s", len ? "," : "", p);
		}
	}
	fclose(f);
	return 0;
}

static void append_bpf_token(char *token, size_t tok_sz)
{
	if (strstr(token, "bpf"))
		return;
	snprintf(token + strlen(token), tok_sz - strlen(token), ",bpf");
}

/* modify a single GRUB_CMDLINE_LINUX* assignment line */
static int edit_grub_cmdline(const char *line, const char *newlsm, char *out, size_t outsz)
{
	const char *q1 = strchr(line, '"');
	const char *q2 = q1 ? strrchr(q1 + 1, '"') : NULL;
	char content[1024], prefix[64];
	const char *l;

	if (!q1 || !q2 || q2 <= q1)
		return -1;
	snprintf(prefix, sizeof(prefix), "%.*s", (int)(q1 - line + 1), line);
	{
		size_t clen = (size_t)(q2 - q1 - 1);

		if (clen >= sizeof(content))
			clen = sizeof(content) - 1;
		memcpy(content, q1 + 1, clen);
		content[clen] = 0;
	}
	l = strstr(content, "lsm=");
	if (l) {
		char token[512], before[1024];
		const char *end = l;
		size_t bl = (size_t)(l - content);

		if (bl >= sizeof(before))
			return -1;
		memcpy(before, content, bl);
		before[bl] = 0;
		while (*end && *end != ' ' && *end != '\t')
			end++;
		snprintf(token, sizeof(token), "%.*s", (int)(end - l), l);
		append_bpf_token(token, sizeof(token));
		snprintf(out, outsz, "%s%s%s%s\"\n", prefix, before, token, end);
		return 0;
	} else {
		/* only add lsm= to GRUB_CMDLINE_LINUX (not _DEFAULT) */
		if (!strstr(line, "GRUB_CMDLINE_LINUX=") ||
		    strstr(line, "GRUB_CMDLINE_LINUX_DEFAULT="))
			return 1;
		{
			char newcontent[1200];

			snprintf(newcontent, sizeof(newcontent), "%s%s lsm=%s",
				 content, *content ? "" : "", newlsm);
			/* trim leading space if content empty */
			if (!*content)
				snprintf(newcontent, sizeof(newcontent), "lsm=%s", newlsm);
			snprintf(out, outsz, "%s%s\"\n", prefix, newcontent);
		}
		return 0;
	}
}

static int check_config_enabled(const char *opt, int *present)
{
	struct utsname u;
	char path[PATH_MAX];
	char line[512];

	*present = -1;
	if (uname(&u) != 0)
		return -1;
	snprintf(path, sizeof(path), "/boot/config-%s", u.release);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, opt, strlen(opt))) {
			const char *eq = strchr(line, '=');

			if (eq)
				*present = (*++eq == 'y' || *eq == 'm');
			break;
		}
	}
	fclose(f);
	return 0;
}

int cmd_uninstall(bool purge, bool restore_grub_cfg)
{
	char bin[PATH_MAX];

	if (geteuid() != 0) {
		fprintf(stderr, "veilbpf: must run as root\n");
		return 1;
	}
	if (have_systemd()) {
		static const char *const stop[] = { "systemctl", "disable", "--now", "veilbpf.service", NULL };

		run_cmd(stop);
	}
	unlink(VEILBPF_UNIT_PATH);
	if (have_systemd()) {
		static const char *const reload[] = { "systemctl", "daemon-reload", NULL };

		run_cmd(reload);
	}
	cmd_stop(NULL);
	loader_cleanup_pins(VEILBPF_PIN_DIR);
	snprintf(bin, sizeof(bin), "%s/veilbpf", VEILBPF_BINDIR);
	if (unlink(bin) == 0)
		printf("removed %s\n", bin);
	if (purge) {
		unlink(VEILBPF_CONF_DEFAULT);
		rmdir("/etc/veilbpf");
		printf("removed %s\n", VEILBPF_CONF_DEFAULT);
	}
	if (restore_grub_cfg) {
		if (restore_grub() == 0) {
			if (rerun_update_grub() == 0)
				printf("restored original grub config; reboot to apply\n");
			else
				fprintf(stderr, "veilbpf: update-grub failed after restoring grub config\n");
		} else {
			fprintf(stderr, "veilbpf: no grub backup found\n");
		}
	}
	printf("veilbpf uninstalled\n");
	return 0;
}

int cmd_lsm_enable(bool disable)
{
	char cur[512] = {}, newlsm[600];
	bool has_bpf = false;
	FILE *in, *out;
	char line[2048];
	int changed = 0;

	if (geteuid() != 0) {
		fprintf(stderr, "veilbpf: must run as root\n");
		return 1;
	}
	if (disable) {
		int r = restore_grub();

		if (r < 0) {
			fprintf(stderr, "veilbpf: cannot restore grub backup\n");
			return 1;
		}
		if (r > 0) {
			fprintf(stderr, "veilbpf: no backup /etc/default/grub.veilbpf.bak\n");
			return 1;
		}
		if (rerun_update_grub() != 0) {
			fprintf(stderr, "veilbpf: update-grub failed\n");
			return 1;
		}
		printf("restored original grub config; reboot to apply\n");
		return 0;
	}
	if (lsm_current(cur, sizeof(cur), &has_bpf) != 0) {
		fprintf(stderr, "veilbpf: cannot read /sys/kernel/security/lsm\n");
		return 1;
	}
	if (has_bpf) {
		printf("BPF LSM already active (%s%s)\n", cur, *cur ? ",bpf" : "bpf");
		printf("direct /proc/<pid> and hidden file paths are protected by the LSM hooks\n");
		return 0;
	}
	{
		int present = -1;

		if (check_config_enabled("CONFIG_BPF_LSM=", &present) == 0 && present == 0) {
			fprintf(stderr, "veilbpf: running kernel has CONFIG_BPF_LSM disabled; "
				"cannot enable BPF LSM on this kernel\n");
			return 1;
		}
	}
	snprintf(newlsm, sizeof(newlsm), "%s,bpf", cur[0] ? cur : "landlock,lockdown,yama,apparmor");
	if (access("/etc/default/grub", R_OK) != 0) {
		fprintf(stderr, "veilbpf: /etc/default/grub not found; add 'lsm=%s' to your kernel cmdline manually\n",
			newlsm);
		return 1;
	}
	if (access("/etc/default/grub.veilbpf.bak", F_OK) != 0) {
		if (copy_file("/etc/default/grub", "/etc/default/grub.veilbpf.bak", 0644) != 0) {
			fprintf(stderr, "veilbpf: cannot back up grub config: %s\n",
				strerror(errno));
			return 1;
		}
	}
	in = fopen("/etc/default/grub", "r");
	out = fopen("/etc/default/grub.veilbpf.tmp", "w");
	if (!in || !out) {
		fprintf(stderr, "veilbpf: cannot edit /etc/default/grub: %s\n", strerror(errno));
		if (in) fclose(in);
		if (out) fclose(out);
		unlink("/etc/default/grub.veilbpf.tmp");
		return 1;
	}
	while (fgets(line, sizeof(line), in)) {
		char nline[2048];
		int is_cmdline = !strncmp(line, "GRUB_CMDLINE_LINUX=", 19) ||
				 !strncmp(line, "GRUB_CMDLINE_LINUX_DEFAULT=", 27);

		if (is_cmdline && strchr(line, '"')) {
			int r = edit_grub_cmdline(line, newlsm, nline, sizeof(nline));

			if (r == 0) {
				fputs(nline, out);
				changed = 1;
				continue;
			}
		}
		fputs(line, out);
	}
	fclose(in);
	fclose(out);
	if (rename("/etc/default/grub.veilbpf.tmp", "/etc/default/grub") != 0) {
		fprintf(stderr, "veilbpf: cannot replace /etc/default/grub: %s\n", strerror(errno));
		return 1;
	}
	if (!changed) {
		fprintf(stderr, "veilbpf: could not find GRUB_CMDLINE_LINUX in /etc/default/grub; "
			"add 'lsm=%s' manually\n", newlsm);
		return 1;
	}
	if (rerun_update_grub() != 0) {
		fprintf(stderr, "veilbpf: update-grub failed; check /etc/default/grub manually\n");
		return 1;
	}
	printf("enabled BPF LSM: lsm=%s\n", newlsm);
	printf("reboot required for it to take effect\n");
	return 0;
}

static int kallsyms_has(const char *sym)
{
	FILE *f = fopen("/proc/kallsyms", "r");
	char line[512];
	int found = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		char *sp = strrchr(line, ' ');
		char *nl;

		if (!sp)
			continue;
		sp++;
		nl = strchr(sp, '\n');
		if (nl)
			*nl = 0;
		if (!strcmp(sp, sym)) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

int cmd_doctor(bool verbose)
{
	struct utsname u;
	char cur[512] = {};
	bool has_bpf = false;
	int maj = 0, min = 0, pat = 0, present = -1;
	struct stat st;

	if (uname(&u) != 0) {
		perror("uname");
		return 1;
	}
	sscanf(u.release, "%d.%d.%d", &maj, &min, &pat);
	printf("veilbpf %s doctor\n", VEILBPF_VERSION);
	printf("  kernel:      %s (%s)\n", u.release, u.machine);
	if (strcmp(u.machine, "x86_64") != 0)
		printf("  WARNING:     x86_64 only; this architecture is not supported\n");
	printf("  variant:     full, compact fallback on verifier rejection\n");
	printf("  symbols:     __x64_sys_getdents64=%s __x64_sys_read=%s __x64_sys_recvmsg=%s\n",
	       kallsyms_has("__x64_sys_getdents64") ? "yes" : "NO",
	       kallsyms_has("__x64_sys_read") ? "yes" : "NO",
	       kallsyms_has("__x64_sys_recvmsg") ? "yes" : "NO");
	printf("  btf:         %s\n", access("/sys/kernel/btf/vmlinux", R_OK) == 0 ? "yes" : "no");
	if (lsm_current(cur, sizeof(cur), &has_bpf) == 0)
		printf("  lsm active:  %s%s\n", cur, has_bpf ? ",bpf" : " (bpf NOT active)");
	check_config_enabled("CONFIG_BPF_LSM=", &present);
	printf("  BPF_LSM cfg: %s\n", present < 0 ? "unknown" :
	       present ? "y" : "n (cannot use LSM direct-path hiding)");
	printf("  direct hide: %s\n", has_bpf ? "available (BPF LSM)" :
	       "unavailable until 'veilbpf lsm-enable' + reboot");
	printf("  bpffs:       %s\n", stat("/sys/fs/bpf", &st) == 0 ? "mounted" : "missing");
	printf("  config:      %s\n", access(VEILBPF_CONF_DEFAULT, R_OK) == 0 ? "present" : "absent");
	return 0;
}
