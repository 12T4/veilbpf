# VeilBPF 1.3.0

[![ci](https://github.com/12T4/veilbpf/actions/workflows/ci.yml/badge.svg)](https://github.com/12T4/veilbpf/actions/workflows/ci.yml)
[![license: GPL-2.0 + NO CLAUDE](https://img.shields.io/badge/license-GPL--2.0%20%2B%20NO%20CLAUDE-blue.svg)](NO_CLAUDE.md)

面向**授权红蓝对抗 / 护网行动**的 Linux 内核态可见性控制工具（eBPF，x86_64）。
隐藏指定进程、文件与端口，使 C2 agent 在防守方常用命令下不可见，并支持崩溃后保持隐藏与 systemd 持久化。

> 仅用于取得书面授权的目标与隔离实验环境。工具需要 root（CAP_BPF / CAP_SYS_ADMIN）。
> 架构说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，测试方法见 [docs/TESTING.md](docs/TESTING.md)，路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)。

---

## 1. 功能

| 目标 | 手段 | 效果 |
|------|------|------|
| 进程 | kprobe/kretprobe `__x64_sys_getdents64`，把隐藏目录项的 `d_reclen` 合并进上一条记录 | `ls /proc`、`ps`、`pgrep`、`find` 看不到；支持按 PID、`comm` 名称、自动跟踪子进程（`hide_children`）与自身隐藏（`hide_self`） |
| 进程（直接路径） | 可选 BPF LSM 伴随程序：`lsm/file_open` + `lsm/inode_getattr` 返回 `-ENOENT`；`lsm/task_kill`、`lsm/ptrace_access_check` 拒绝探测/调试 | `ls /proc/<pid>`、`cat /proc/<pid>/status`、`stat`、`open` 均报 `No such file or directory`；`kill -0` 返回 `Operation not permitted`；`ptrace`/`pidfd_getfd` 被拒（真实信号如 SIGTERM 仍放行，避免影响 `stop`） |
| 文件 | getdents64 按 basename 哈希隐藏；LSM 同时拦截 `open`/`stat` | 目录列表中消失；LSM 开启时直接 `cat`/`stat` 指定路径也返回 ENOENT |
| 网络文本 | kretprobe `__x64_sys_read` 扫描 read(2) 返回缓冲区，将匹配 `:<端口> ` 的整行替换为空格 | `/proc/net/{tcp,tcp6,udp,udp6}` 中的连接/监听行消失；`cat`/`grep`/多数脚本读取不到 |
| 网络 netlink | kprobe/kretprobe `__x64_sys_recvfrom`、`__x64_sys_recvmsg`、`__x64_sys_recvmmsg`，将 `SOCK_DIAG_BY_FAMILY` 应答中的 `idiag_family` 清零 | `ss -tln` / `ss -tanp` 及使用 `recvmmsg(2)` 批量读取 sock_diag 的工具看不到匹配端口的 socket |
| cgroup / conntrack 文本 | kprobe `open`/`openat` 追踪 fd 类型 + `read` 额外 kretprobe 状态机：空白化隐藏 PID 行与 conntrack 端口行（保留换行符） | `cgroup.procs` / `cgroup.threads` 中隐藏进程的 PID 行变成空行；`/proc/net/nf_conntrack`、`/proc/net/ip_conntrack`（内核启用 `CONFIG_NF_CONNTRACK_PROCFS` 时）中匹配端口的连接行变成空行 |
| 反探测 | BPF LSM `task_kill` / `ptrace_access_check`；stealth 下 `BPF_OBJ_GET_INFO_BY_FD` 输出擦除 | 隐藏 PID 的 `kill -0`/`ptrace`/`pidfd_getfd` 返回 `EPERM`；对 hidden BPF 对象的 info 查询返回全零 |
| 低痕迹 | memfd 名称 `libc.so.6`、comm 别名 `kworker/0:1`、启动后清零 argv/`/proc/self/cmdline` | `ps`/`top` 看到内核线程样式的名字，`cmdline` 为空；`--no-comm-alias` / `--no-scrub-args` 可关闭 |
| 持久化 | systemd 服务 + bpffs pin（link、progs 地图、stats） | 开机自启、进程崩溃自动拉起；即使被 `kill -9`，隐藏仍然生效，重启后自动清理旧 pin 并接管 |

配置热更新：向 daemon 发送 `SIGHUP` 会重新读取配置并增量更新 BPF maps，不中断隐藏。

---

## 2. 架构与内核兼容性

所有 BPF 源码集中在 `bpf/veilbpf.bpf.c`（通用隐藏）与 `bpf/veilbpf_lsm.bpf.c`（LSM 伴随）。
循环用**尾调用状态机**实现，不依赖 `bpf_loop`（5.17+）或 verifier 有界循环（5.3+），全部内存访问使用 `bpf_probe_read` / `bpf_probe_write_user`。

编译时生成 3 份 BPF 对象并静态嵌入单文件可执行程序，加载时按内核版本自动选择：

| 变体 | 适用内核 | 结构 | 说明 |
|------|----------|------|------|
| `full` | >= 5.10 | 公共解析函数为 BPF-to-BPF 子程序（noinline），大 chunk（GD=256 / RD=1024 / NL=512） | 单次 tail-call 链可扫描 7680 个目录项 / 30KB 文本 / 15360 条 netlink 消息；校验失败时自动回退 `compact` |
| `compact` | >= 5.10（回退） | 子程序 + 小 chunk（48 / 128 / 64），额外多挂 1 个 read kretprobe | 指令数远小于 4096；覆盖约 1440 目录项 / 7.5KB 文本 |
| `compat` | 4.17 – 5.9 | **完全内联**，无任何 bpf-to-bpf 调用（5.10 之前 verifier 不允许 tail_call 与子程序调用混用），chunk（12 / 44 / 36） | 代码量严格 <= 4096 条指令/程序；自动多挂 2 个 getdents kretprobe + 3 个 read kretprobe，多条 tail-call 链接力扫描，覆盖约 1080 目录项 / 5.3KB 文本 |

> 兼容性关键点：Linux < 5.10 的 verifier 明确拒绝 “tail_calls are not allowed in programs with bpf-to-bpf calls”，因此 `compat` 变体把所有 helper 逻辑内联，并用 `NAME_HASH_CHUNKS=1`（只哈希文件名前 16 字节）压缩指令数。

**内核要求与限制**

- 仅支持 **x86_64**（使用 `__x64_sys_*` 符号与固定 x86_64 `pt_regs` 偏移），要求内核 **>= 4.17**；32 位/compat 系统调用、ARM64 等未适配。
- 需要 root（CAP_BPF/CAP_SYS_ADMIN/CAP_PERFMON）。开启 `kernel.lockdown`/Secure Boot 或禁用 kprobe 的环境会失败（加载报 EPERM）。
- **直接 `/proc/<pid>` 与隐藏文件的 open/stat 隐藏** 需要 BPF LSM：`CONFIG_BPF_LSM=y`、内核 BTF（`/sys/kernel/btf/vmlinux`）、且内核启动参数 `lsm=...,bpf` 生效（见 `veilbpf lsm-enable`）。没有 LSM 时进程/文件仍从目录列表消失、网络仍隐藏，但直接按路径访问仍可见（工具会自动降级，`status/log` 显示 `lsm=off`）。
- 不同内核版本 `lsm=` 列表不同（如 Debian/Ubuntu 默认含 `landlock,lockdown,yama,apparmor`，RHEL/CentOS 可能只有 `selinux` 等），`lsm-enable` 会读取当前列表并追加 `bpf`；若原 cmdline 没有 `lsm=`，则把 `lsm=<当前列表>,bpf` 写入 `GRUB_CMDLINE_LINUX`（并自动适配 update-grub / grub2-mkconfig 与各发行版 grub.cfg 路径）。
- `compat` 变体（4.17–5.9）文件名哈希仅取前 16 字节：超过 16 字节的名字只能按前 16 字节匹配（可能漏匹配，LSM 侧 48 字节哈希也可能不匹配长名）；5.7–5.9 才支持 BPF LSM，此组合属边缘场景。
- 需要内核开启 `CONFIG_KPROBES=y`（发行版默认开启）。

---

## 3. 编译

依赖（Debian/Ubuntu 示例）：

```bash
apt-get install -y clang gcc make libbpf-dev libelf-dev zlib1g-dev libzstd-dev
# 仅重新生成 bpf/vmlinux.h 时需要：
apt-get install -y bpftool linux-tools-common
```

```bash
make              # 生成 ./veilbpf（动态链接 libbpf/libelf/zlib）
make STATIC=1     # 静态链接（需 libzstd-dev；实测 4.3MB 静态二进制可正常运行）
make check        # 构建并验证 CLI 与 compat 程序指令数 (<4096)
make clean
# 若仓库内 bpf/vmlinux.h 与目标内核差异较大（LSM 程序使用 CO-RE vmlinux.h），
# 可在目标内核上重新生成：
make regen-vmlinux
```

产物为一个自包含二进制：`full/compact/compat` 三个 BPF 目标文件与 `vmlinux.h` 编译出的 LSM 对象都通过 `src/embed.S` 嵌入，部署时只需拷贝一个 `veilbpf` 文件。

---

## 4. 快速使用

```bash
# 1) 自检：查看内核能力、符号、BTF、BPF LSM、bpffs、配置
./veilbpf doctor

# 2) 启用 BPF LSM（若尚未启用；需要重启一次）
./veilbpf lsm-enable
reboot

# 3) 写配置（可参考 veilbpf.conf.example）
mkdir -p /etc/veilbpf
cp veilbpf.conf.example /etc/veilbpf/veilbpf.conf
vi /etc/veilbpf/veilbpf.conf

# 4) 安装成 systemd 服务并启动（拷贝二进制到 /usr/local/sbin/veilbpf）
./veilbpf install --config /etc/veilbpf/veilbpf.conf
# 或不带 --config 时自动生成模板配置 /etc/veilbpf/veilbpf.conf

# 5) 观察状态 / 统计 / 调整配置
./veilbpf status
kill -HUP $(cat /run/veilbpf.pid)     # 热加载配置
./veilbpf stop                        # 停止并清理所有 pin（恢复可见）
./veilbpf uninstall [--purge] [--restore-grub]
```

前台调试（不安装 systemd）：

```bash
./veilbpf daemon -c /path/to/veilbpf.conf -v
# 可选：--force-legacy 强制使用 compat（pre-5.10 全内联）对象
#       --no-lsm 不加载 LSM 伴随程序
#       --no-pin 不写 bpffs pin（崩溃后隐藏不保持）
```

配置示例（详见 `veilbpf.conf.example`）：

```ini
hide_comm = agent_sim
hide_name = secret.txt
hide_port = 4444
hide_children = yes
hide_self = yes
pin = yes
```

行为说明：

- `hide_comm`：每 500ms 扫描 `/proc/*/comm` 匹配进程名（comm 最长 15 字符）；`hide_children=yes` 会通过父进程关系闭包加入子孙进程。
- `hide_self=yes`：把 veilbpf daemon 自身 PID 加入隐藏集合；daemon 线程自身通过 `cfg[2]` tgid 旁路所有过滤，保证自身工作不受影响。
- `hide_pid` 可直接指定 PID（初始解析后持续保留；若 PID 消亡自动清理）。
- `hide_port` 同时匹配本地端口和远端端口（监听行与已建立连接行都会隐藏），端口以十六进制大写 4 位在 `/proc/net/*` 文本中匹配，以网络字节序在 sock_diag 中匹配；TCP/UDP、IPv4/IPv6 通用。
- 文件名隐藏为整串 basename 精确匹配（48 字节内，`h = h*131 + c`，首字节 0 截断；`compat` 构建限制 16 字节）。

### 低痕迹参数化模式（`veilbpf run`，v1.1+）

不需要写配置文件、不需要 `install`、不修改 systemd/grub，所有目标直接用参数给出：

```bash
# 最常用：后台运行，隐藏进程名、端口、文件名
./veilbpf run --comm c2agent --port 4444 --name secret.txt --background

# 前台调试（可见实时日志；停止：Ctrl-C 或 kill -TERM）
./veilbpf run --comm c2agent --port 4444 -v

# 低痕迹加强：memfd 内存态执行 + 启动成功后删除磁盘二进制 + 不写 pidfile
cp veilbpf /dev/shm/veilbpf
/dev/shm/veilbpf run --comm c2agent --port 4444 --name secret.txt \
    --ephemeral --self-delete --no-pidfile --background
```

参数说明：

| 参数 | 作用 |
|------|------|
| `--comm NAME[,NAME...]` | 按进程 comm 隐藏（最长 15 字符，可重复/逗号分隔） |
| `--pid PID[,PID...]` | 按 PID 隐藏 |
| `--name FILE[,FILE...]` | 按 basename 隐藏文件 |
| `--port PORT[,PORT...]` | 隐藏 TCP/UDP 端口（`/proc/net/*` 与 `ss`） |
| `--children` / `--no-children` | 是否隐藏子孙进程（默认开） |
| `--hide-self` / `--no-hide-self` | 是否隐藏 daemon 自身（默认开） |
| `--pin` / `--no-pin` | 是否 pin 到 bpffs 以支持崩溃保持（**run 模式默认关**；需要崩溃保持时显式加 `--pin`） |
| `--stealth` / `--no-stealth` | 内核级自隐藏：隐藏自身 BPF 对象/`bpftool` 枚举、pin 目录与 readlink（默认开） |
| `--comm-alias NAME` / `--no-comm-alias` | daemon comm 别名（默认 `kworker/0:1`）或保留原名 |
| `--no-scrub-args` / `--scrub-args` | 是否清零 argv/`/proc/self/cmdline`（默认清零） |
| `--no-lsm` | 不加载 BPF LSM 伴随程序 |
| `--force-legacy` | 强制 `compat` 变体（4.17–5.9） |
| `-d`, `--background` | fork 到后台，启动成功后打印 PID |
| `--ephemeral` | 把自身复制到 `memfd` 后用 `execveat` 执行，运行进程不再依赖磁盘上的 exe 文件 |
| `--self-delete` | 隐藏生效后 `unlink` 磁盘上的原二进制（不可恢复，慎用） |
| `--pidfile PATH` | 自定义 pidfile（默认 `/run/veilbpf.pid`） |
| `--no-pidfile` | 不写 pidfile；启动输出会打印 PID，停止用 `kill -TERM <pid>` |
| `-q`, `--quiet` | 静默启动摘要 |
| `-v`, `--verbose` | 打印加载诊断 |

低痕迹模式默认避免：配置文件、systemd unit、grub 修改、日志文件、bpffs pin、安装到 `/usr/local/sbin`。
v1.2 起 `run` 默认启用内核级 `stealth`（`--no-stealth` 可关闭）：`bpftool` 枚举不到自身 BPF 对象，
`ls /sys/fs/bpf` 看不到 pin 目录，`readlink /proc/<hidden_pid>/exe` 返回伪路径（即使 `--ephemeral`
的 `/memfd:veilbpf` 也会被掩盖）。
v1.3 起 `run` 额外的低痕迹默认值：匿名 memfd 名称改为 `libc.so.6`；daemon comm 改为
`kworker/0:1`（`--comm-alias`/`--no-comm-alias` 可改）；启动完成并通知父进程后清零所有 argv
字符串（`/proc/self/cmdline` 全 NUL，`--no-scrub-args` 可关闭）；LSM 拒绝隐藏 PID 的
`kill -0`/`ptrace`/`pidfd_getfd`，stealth 对 `BPF_OBJ_GET_INFO_BY_FD` 的 info 输出做擦除。
剩余痕迹：`--pin` 在无 BPF LSM 时 pin 目录直接路径仍可见；`--pidfile` 仍会写 pidfile；
`--self-delete` 删除二进制本身是可见事件；内核内存、已有 fd、`/proc/kallsyms`、带 eBPF
感知的 EDR 等更底层取证仍可能发现 BPF 对象。低痕迹是减少常规盘点痕迹，而不是完全无痕 anti-forensics。

### 内核级自隐藏（stealth，v1.2+，默认开启）

`stealth = yes`（`run` 默认开启，可用 `--no-stealth` 或配置 `stealth = no` 关闭）在内核层
隐藏工具自身产生的可被枚举痕迹：

- **隐藏自身 BPF 对象**：kprobe/kretprobe `__x64_sys_bpf` 过滤 `BPF_*_GET_NEXT_ID`、
  `BPF_*_GET_FD_BY_ID`，并在 daemon 启动后把自身的 program/map/link/BTF ID 写入
  `hid_ids` map；`bpftool prog show` / `map show` / `link show` / `btf list` 不再列出
  VeilBPF 的对象，同时不影响其他 BPF 对象继续枚举。
- **隐藏 bpffs pin**：启动时把 `pin_dir` 写入主 BPF 与 LSM 的 `pinpath` map；LSM
  `file_open`/`inode_getattr` 对 `/sys/fs/bpf/veilbpf` 及其下路径返回 `-ENOENT`，
  getdents 同时隐藏 `veilbpf` 目录项；`BPF_OBJ_GET` 命中 pin 前缀（含 `BPF_F_PATH_FD`
  相对路径绕过）时被拦截，`bpftool map show pinned /sys/fs/bpf/veilbpf/stats` 不可用。
- **隐藏 `/proc/<hidden_pid>/exe` readlink**：Linux 的 `vfs_readlink()` 直接调用
  `proc_pid_readlink()`，不经过 LSM `inode_readlink` hook；因此通过
  kprobe/kretprobe `__x64_sys_readlink` / `__x64_sys_readlinkat` 解析
  `/proc/<digits>[/...]` 并查询 `hidden_pids`，命中时在 syscall 返回前把用户缓冲区
  改写为伪路径（如 `/usr/bin/python3`），包括 memfd 执行时的 `/memfd:veilbpf`。
- **兼容性**：`stealth` 默认开启；旧内核（4.17–5.9）的 `compat` 变体同样包含上述
  kprobe 程序（单个程序均 < 4096 指令）。无 BPF LSM 时，`bpftool`/readlink/`BPF_OBJ_GET`
  过滤仍生效，但 pin 目录的直接文件路径无法用 LSM 拦截（只有目录列表隐藏）。
- **限制**：`stealth` 下 `veilbpf status` 无法通过 `BPF_OBJ_GET` 读取 pinned `stats`
  map（会显示 `stats: pinned stats map not found`），但 daemon/pins/config 仍可查看。
  `bpftool` 枚举隐藏不等于无痕：已有 fd/内核内存取证/可加载内核模块/带 eBPF 感知的
  EDR 仍可能发现 BPF JIT 与 map；`bpftool prog show id <N>` 若直接持有 fd 或通过
  `BPF_OBJ_GET_INFO_BY_FD` 查询仍可能读到信息。内核级自隐藏不是防 root 取证。

### 崩溃保持与清理

- `pin = yes` 时，所有 attach 的 link、tail-call 用的 `progs` map 与统计 map 都 pin 在 `/sys/fs/bpf/veilbpf/`（`progs` 必须 pin：内核会在 map 最后一个用户态引用消失时清空 prog_array，导致 tail-call 循环程序被卸载；实测验证过该坑）。
- daemon 被 `kill -9` 后，pinned link + pinned `progs` map 使 getdents/read/netlink/LSM 全部继续生效，重启 daemon 会先清理旧 pin 再重新加载并接管。
- `veilbpf stop` 会向 pidfile 中的 daemon 发 SIGTERM（清理 pin 并退出）；若 daemon 已崩溃，则清理残留 pin。注意：检测进程存活时会识别未回收的 zombie，避免同 shell 启动/停止时误判。
- `pin_dir` 建议保持默认 `/sys/fs/bpf/veilbpf`（`stop`/`uninstall`/`status` 默认清理与读取该目录）。

---

## 5. 验证记录（实验机：Ubuntu 24.04, kernel 6.8.0-155-generic, x86_64, BPF LSM active）

使用 `tests/agent_sim.py`（comm=`agent_sim`，监听 0.0.0.0:4444，spawn 子进程 `sleep 1000`）、`tests/test.conf`、`tests/gen_big.py`（带 `/proc/net/tcp` 表头的模拟文本）实测通过：

- **full 变体**：`ls /proc` / `ps` / `pgrep` 隐藏 agent、子进程、daemon；`/proc/<pid>` 直接访问 ENOENT；`ls testdir` 仅剩 `public.txt`，`cat/stat secret.txt` ENOENT；`grep 115C /proc/net/tcp` = 0；`ss -tln | grep 4444` = 0；模拟文本中 25KB 偏移处的隐藏行被抹除；普通文件（无表头、含 `:115C ` 字样）读取不受影响。
- **compat 变体（`--force-legacy`）**：相同检查全部通过；4 个 read kretprobe + 3 个 getdents kretprobe 生效（17 个 pin）；模拟文本 offset 3000 隐藏（证明多实例接力扫描），offset 6000 超出 5.3KB 覆盖上限按预期保留；`dd bs=4096` 分块读取时第一块含表头，后续块通过 `rd_open` 续读状态继续隐藏；4001 文件目录中按 readdir 顺序位于第 759 项的 `secret.txt` 被隐藏（单实例仅 360 项覆盖，证明多 kretprobe 有效）。
- **读路径误伤防护**：仅当 read 缓冲区开头 18 字节匹配 `"  sl  local_address"`（/proc/net 表头）或同一 fd 的续读才会扫描；无表头的普通脚本/文本不会被改写（测试文件内容保持完整）。
- **崩溃保持**：`kill -9` daemon 后 full/compat 的进程/文件/端口/直接路径隐藏全部保持，`stop` 后全部恢复可见且 pin 清理干净。
- **配置热更新**：追加 `hide_name = public.txt` 后 `SIGHUP`，`ls testdir` 立即为空；恢复配置后恢复。
- **安装/卸载**：`doctor`、`lsm-enable`（已激活时幂等提示）、`install --config`（systemd active/enabled、配置拷贝、重启服务后隐藏仍生效）、`uninstall --purge`（服务/二进制/配置/pin 清理、grub 保持原样）。
- **v1.3（①–⑥，full/compat/静态二进制均验证）**：LSM `task_kill` 仅对隐藏 PID 的 `kill(pid,0)` 返回 `-EPERM`（真实信号放行，避免内核 `kill_pid_info()` 对 `-ESRCH` 无限重试；`pid_running` 将 `kill(pid,0)` 的 EPERM 视为存活，`veilbpf stop` 正常）；`ptrace`/`pidfd_getfd` 返回 `EPERM`，`kill -TERM` 仍可终止目标。`cgroup.procs` 5 行中 2 个隐藏 PID 行变成空行且换行符保留；合成 `/tmp/nf_conntrack` 中 `sport=4444`/`dport=4444` 行空白化、非匹配行不变（实验机内核未开 `CONFIG_NF_CONNTRACK_PROCFS`，用合成文件验证解析器）。`recvmmsg` sock_diag 在一条 UDP 应答含 3 条 `inet_diag_msg` 时仅隐藏第 2 条匹配项（`ss`/原始 dump 的 `idiag_family=0`），UDP `recvmmsg` 正常数据不受影响。`comm_alias`/`--no-scrub-args`/`--ephemeral --self-delete`/`--no-pidfile` 回归通过（memfd 显示 `/memfd:libc.so.6 (deleted)`）。
- **v1.2 内核级 stealth（默认开启，full/compat/静态二进制均验证）**：启用前后 `bpftool prog/map/link show` 与 `btf list` 计数完全一致（自身 19 个 prog / 24 个 map / 10 个 link 及 BTF 全部不可见）；`--pin` 时 `ls /sys/fs/bpf` 为空、pin 路径直接 `ls/stat/cat` 与 `BPF_OBJ_GET` 均失败，`kill -9` 后隐藏与 stealth 保持，`stop` 清理后恢复基线；`readlink /proc/<hidden_pid>/exe` 返回伪路径 `/usr/bin/python3`（包括 `--ephemeral` memfd 执行）；`--no-stealth` 恢复枚举可见性；实验机测试后已清理 daemon/pin/测试进程。

---

## 6. 已知限制与注意事项

1. **read(2) 文本隐藏是缓冲区扫描**：只 hook `__x64_sys_read`，不覆盖 `pread64`/`readv`/`preadv`/`io_uring` 等路径；单次链覆盖上限见上表（full 约 30KB / compat 约 5.3KB）。超出覆盖范围的隐藏行会原样返回；`/proc/net/tcp` 行被 read 缓冲区边界截断时也可能漏隐藏。
2. **表头门控**：首次 read 返回至少 18 字节且以 `/proc/net` 表头开头才进入扫描；随后同一任务同一 fd 的续读通过 `rd_open` 状态继续（若程序只读前几字节就关闭 fd 且复用同一 fd 号读取其他文件，存在极小的误判窗口）。用极小缓冲区（单字节 read）从头逐字节读取会绕过表头检查。
3. **直接路径隐藏依赖 BPF LSM**；无 LSM 内核只能做到目录列表隐藏 + 网络隐藏，直接 `cat /proc/<pid>/...` 或打开已知隐藏文件名仍可见。开启 `lsm-enable` 后需重启一次；`lsm=` 启动参数写错可能导致系统无法启动，工具修改前会备份 `/etc/default/grub.veilbpf.bak`（`lsm-disable` / `uninstall --restore-grub` 可恢复），生产/实验环境请确认有带外控制台。
4. **`compat`（4.17–5.9）限制**：文件名仅哈希前 16 字节；read 的 `lines/bytes` 统计不计数（`_BUMP` 为节省指令在 compat 中关闭，`trunc` 仍计数）；getdents 单条链 12 项，多实例合计约 1080 项/次 syscall；read 多实例合计约 5.3KB/次。
5. **getdents 第一条记录无法隐藏**：合并进上一条 `d_reclen` 的机制要求存在前一条记录（`no_prev` 统计），`/proc` 中 `ls` 通常以 `.`/`..` 开头，隐藏项在第一位时可能露出。
6. **可见性**：root 通过 `bpftool`、`bpftool link list`、`/sys/fs/bpf`、内核日志、`dmesg`、tracefs 等仍可发现 BPF 程序与 pin 文件；本工具目标是常规进程/文件/网络视图隐藏，不是对抗内核级取证/完整性审计。需在被监控前部署。
7. **指令/性能**：`full` 的 unrolled tail-call 程序约 5k 条 BPF 指令，启动加载约 1–2 秒；对每次 getdents/read/recvmsg 都有 hook 开销，缓冲区越大扫描越多（单链有时间上限，超限记 `trunc`）。`status` 中的统计为每 CPU 近似计数（map 原子加），仅供参考。
8. **文件名哈希冲突**：64 位哈希理论上有碰撞可能，导致同名哈希的非目标文件被隐藏（概率极低）；测试环境可接受。
9. **配置路径**：systemd 单元默认读取 `/etc/veilbpf/veilbpf.conf`；`veilbpf status -c FILE` 可查看指定配置摘要。`pin_dir` 自定义时 `stop/uninstall` 不会清理自定义目录。
10. **与其它 eBPF 程序共存**：同一函数上多个 kprobe/BPF LSM 程序可共存；但若系统已有安全产品阻止非白名单 BPF 或限制 kprobe，本工具可能加载失败（`-v` 查看 verifier 日志）。

---

## 7. 文件结构

```
veilbpf/
├── Makefile
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                  # GNU GPL-2.0-only 正文
├── NO_CLAUDE.md             # NO CLAUDE 附加限制（改写自 the-shop/mitnc MITNC-1.0）
├── veilbpf.conf.example
├── docs/
│   ├── ARCHITECTURE.md      # 架构、状态机与内核兼容性设计
│   ├── TESTING.md           # 本地与实验机测试流程
│   └── ROADMAP.md           # 后续计划
├── .github/
│   ├── workflows/ci.yml     # GitHub Actions：动态/静态构建、compat 指令数检查
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── bpf/
│   ├── veilbpf.bpf.c        # 通用隐藏（getdents/read/netlink，多内核变体）
│   ├── veilbpf_lsm.bpf.c    # BPF LSM 伴随（/proc/<pid>、隐藏文件名）
│   └── vmlinux.h            # LSM CO-RE 头（可由 make regen-vmlinux 重新生成）
├── src/
│   ├── embed.S              # 把 3 个通用变体 + LSM 共 4 个 BPF 对象嵌入 .rodata
│   ├── veilbpf.h            # 版本、结构、常量、接口
│   ├── main.c               # CLI 入口/帮助
│   ├── config.c             # 配置解析/模板
│   ├── loader.c             # libbpf 加载、变体选择、attach/pin、热更新
│   ├── daemon.c             # 进程解析/信号循环/stop/status
│   └── install.c            # systemd/grub/doctor/install/uninstall
└── tests/
    ├── agent_sim.py         # 模拟 C2 进程（comm=agent_sim + 监听 4444 + 子进程）
    ├── test.conf            # 集成测试配置
    ├── gen_big.py           # 生成带 proc 表头的大文本，验证 read 覆盖/门控
    └── plain_pattern.txt    # 无表头普通文件，验证不会被误改
```

发布产物（`veilbpf` / `veilbpf-static`、`build/`、`*.o`）不入库，由 CI 或本地 `make` 生成；
如需直接部署，可在实验机 `make STATIC=1` 后拷贝单个 `veilbpf` 文件到目标机。

---

## 8. 常用命令速查

```bash
veilbpf doctor [-v]                     # 内核能力自检
veilbpf run [options]                   # 低痕迹参数化模式（推荐，见 run --help）
veilbpf daemon [-c FILE] [--force-legacy] [--no-lsm] [--no-pin] [-v]
veilbpf status [-c FILE] [--pidfile FILE]  # daemon 状态/配置/计数器
veilbpf stop [--pidfile FILE]           # 停止并清除隐藏
veilbpf install [--config FILE]         # 安装 systemd 服务并启动
veilbpf uninstall [--purge] [--restore-grub]
veilbpf lsm-enable | lsm-disable        # grub 启动参数添加/恢复 bpf LSM
veilbpf version | help
```

## 9. 授权声明与许可证

本工具为 Linux 内核 eBPF 隐藏技术研究/授权红蓝对抗演练用途，仅可在获得明确授权的测试环境、护网演练资产或自有实验机上使用。使用者应遵守当地法律及授权范围；因未授权使用造成的后果由使用者自行承担。

本项目采用 **GNU GPL v2.0**（见 [LICENSE](LICENSE)）**加 NO CLAUDE 附加限制**
（见 [NO_CLAUDE.md](NO_CLAUDE.md)，改写自 [the-shop/mitnc](https://github.com/the-shop/mitnc) 的 MITNC-1.0 第 1、2 节）。
由于 GPL-2.0 不允许附加限制，二者组合后的项目属于 **source-available**，不声称整体通过 OSI 认证；不接受附加限制者不得使用本项目。
贡献流程与测试要求见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全披露见 [SECURITY.md](SECURITY.md)，版本记录见 [CHANGELOG.md](CHANGELOG.md)。
