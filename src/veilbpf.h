#ifndef VEILBPF_H
#define VEILBPF_H

#include <stdbool.h>
#include <stdint.h>
#include <limits.h>

#define VEILBPF_VERSION "1.3.0"
#define VEILBPF_PIN_DIR "/sys/fs/bpf/veilbpf"
#define VEILBPF_PIDFILE "/run/veilbpf.pid"
#define VEILBPF_CONF_DEFAULT "/etc/veilbpf/veilbpf.conf"
#define VEILBPF_LIBDIR "/usr/local/lib/veilbpf"
#define VEILBPF_BINDIR "/usr/local/sbin"
#define VEILBPF_UNIT_PATH "/etc/systemd/system/veilbpf.service"

#define MAX_PIDS 256
#define MAX_COMMS 64
#define MAX_NAMES 256
#define MAX_PORTS 64
#define NAME_LEN 64
#define COMM_LEN 32
#define MAX_RESOLVED 4096
#define STATS_COUNT 32

struct veilbpf_config {
	unsigned int pids[MAX_PIDS];
	int npids;
	char comms[MAX_COMMS][COMM_LEN];
	int ncomms;
	char names[MAX_NAMES][NAME_LEN];
	int nnames;
	unsigned int ports[MAX_PORTS];
	int nports;
	int hide_children; /* default 1 */
	int hide_self;     /* default 1 */
	int pin;           /* default 1 */
	int stealth;       /* default 1: hide own BPF ids, pins and proc readlink */
	char comm_alias[COMM_LEN]; /* optional benign comm for the daemon */
	char pin_dir[PATH_MAX];
};

struct veilbpf_stats {
	uint64_t v[STATS_COUNT];
};

struct veilbpf_loader;

/* config.c */
void cfg_defaults(struct veilbpf_config *cfg);
int cfg_assign(struct veilbpf_config *cfg, const char *key, char *val);
int cfg_load(struct veilbpf_config *cfg, const char *path);
int cfg_write_template(const char *path);

/* loader.c */
struct veilbpf_loader *loader_create(const struct veilbpf_config *cfg,
				    bool force_legacy, bool no_lsm,
				    bool verbose);
void loader_destroy(struct veilbpf_loader *ld);
int loader_apply_config(struct veilbpf_loader *ld,
			const struct veilbpf_config *cfg);
int loader_update_pids(struct veilbpf_loader *ld,
		       const unsigned int *pids, int npids);
int loader_get_stats(struct veilbpf_loader *ld, struct veilbpf_stats *st,
		     struct veilbpf_stats *lsm_st);
bool loader_lsm_active(const struct veilbpf_loader *ld);
const char *loader_variant(const struct veilbpf_loader *ld);
bool loader_stealth_active(const struct veilbpf_loader *ld);
int loader_pin_paths(int *fds, char paths[][PATH_MAX], int max);

/* daemon.c */
int cmd_daemon(const char *conf_path, bool force_legacy, bool no_lsm,
	       bool no_pin, bool verbose);
int cmd_run(int argc, char **argv);
int cmd_stop(const char *pidfile);
int cmd_status(const char *conf_path, const char *pidfile);

/* install.c */
int cmd_install(const char *conf_src);
int cmd_uninstall(bool purge, bool restore_grub);
int cmd_lsm_enable(bool disable);
int cmd_doctor(bool verbose);

#endif
