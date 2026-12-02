# Operations

## Deploy

Build on the target or copy the binary and the BPF object together:

    make build
    make bpf
    sudo install -m 0755 bin/argus /usr/local/bin/argus
    sudo install -m 0644 bpf/argus_bpfel.o /usr/local/lib/argus/argus_bpfel.o

The loader resolves `bpf/argus_bpfel.o` relative to the working directory by
default. Set `object_path` in the config file or pass `--config` with an
absolute path when running from another directory.

## Requirements

- Kernel 5.8 or newer.
- BTF exposed at /sys/kernel/btf/vmlinux.
- CONFIG_BPF, CONFIG_BPF_SYSCALL, CONFIG_BPF_JIT, and CONFIG_DEBUG_INFO_BTF.
- Root or CAP_BPF plus CAP_PERFMON for the kprobes.
- Go 1.23.4 to build; the binary has no runtime dependency beyond libc.

Check before starting:

    argus check
    argus check --json

## Run

    argus top --source ebpf --duration 10s --top 10
    argus watch --source ebpf
    argus flows --source ebpf --duration 10s
    argus anomalies --source ebpf --duration 60s --json
    argus flame --duration 5s --out /var/tmp/argus-flame.svg

`--source auto` tries eBPF and falls back to the simulator, printing the reason
to stderr. Use `--source ebpf` in production so a silent fallback cannot hide a
broken deployment.

## Configure

A JSON file sets every tunable. Durations accept `"5s"` or integer
nanoseconds.

    {
      "source": "ebpf",
      "object_path": "/usr/local/lib/argus/argus_bpfel.o",
      "interval": "1s",
      "window": "10s",
      "bucket": "1s",
      "top_n": 15,
      "max_flows": 8192,
      "flow_ttl": "5m",
      "ringbuf_bytes": 524288,
      "anomaly": {"alpha": 0.2, "threshold": 3, "cooldown": "30s", "min_samples": 5},
      "disabled_event_types": []
    }

Flags override the file: `--interval`, `--window`, `--bucket`, `--top`,
`--duration`, `--seed`, `--json`.

## Sizing

- `ringbuf_bytes` must be a power of two and a multiple of the page size. The
  kernel rounds up. Watch the `dropped` field in every header.
- `max_flows` bounds memory. Measured cost is 501 B per flow, so 8192 flows is
  about 4 MB.
- `window` divided by `bucket` is the number of rate buckets. Keep it under 60
  to bound rate computation.
- `interval` controls render frequency, not collection frequency. Collection is
  continuous.

## systemd unit

    [Unit]
    Description=argus observability agent
    After=network.target

    [Service]
    ExecStart=/usr/local/bin/argus watch --source ebpf --config /etc/argus/config.json
    Restart=on-failure
    User=root
    AmbientCapabilities=CAP_BPF CAP_PERFMON

    [Install]
    WantedBy=multi-user.target

## Troubleshoot

| Symptom | Cause | Action |
| --- | --- | --- |
| `ebpf: unavailable: not running as root` | missing privileges | run as root or grant CAP_BPF and CAP_PERFMON |
| `kernel BTF not exposed` | CONFIG_DEBUG_INFO_BTF off | use a BTF-enabled kernel or the simulator |
| `BPF object missing` | object not built or wrong path | run `make bpf` and set `object_path` |
| `attach tcp_v4_connect: ...` | symbol missing or kprobe blocked | check `/proc/kallsyms` and kernel lockdown |
| `dropped` grows | ring buffer too small or reader stalled | raise `ringbuf_bytes`, reduce disabled events |
| all rates zero | no matching activity | confirm the workload runs on this host and the events are not disabled |

## Upgrade

1. Build the new binary and object with the same Go and clang versions.
2. Stop the agent, replace both files, and start it again.
3. Compare `argus check` output before and after.
4. The ring buffer wire format is versioned by the 80 byte record size. A
   change requires rebuilding the object and the binary together.

## Backup and restore

The agent is stateless. Preserve the config file, the BPF object, and any saved
event captures (`argus replay --file`). No database exists.

## Uninstall

Stop the service, remove the binary, the object, and the config file. No kernel
module is installed, so nothing remains in the kernel after the process exits.
