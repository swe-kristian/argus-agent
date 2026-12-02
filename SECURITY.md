# Security policy

## Threat model

argus-agent runs in two modes.

Kernel mode loads BPF programs with root or CAP_BPF. The attack surface is the
BPF verifier boundary: the programs read fixed offsets from kernel structs
through `bpf_probe_read_kernel` and copy bounded strings into a ring buffer.
They do not write to kernel memory, do not modify packet data, and do not
expose a control channel back into the kernel. The Go loader verifies the
object and refuses to attach when the host lacks BTF or privileges.

Simulator mode reads /proc, which is world readable, and generates synthetic
data. It never writes outside its working directory.

The CLI writes flame graphs and JSON to paths chosen by the operator. It does
not listen on a network port and does not execute external commands.

## Reporting a vulnerability

Email security@argus-agent.invalid with a description, the affected version,
the kernel and Go versions, and a reproducer. Reports are acknowledged within
72 hours. Please do not open a public issue for an unpatched vulnerability.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.0 | Yes, security fixes only |

Older versions are not supported.
