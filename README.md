# container-bench-scan

![CI](https://github.com/shadman1996/container-bench-scan/actions/workflows/ci.yml/badge.svg)

Zero-dependency offline **Dockerfile**, **docker-compose**, and **Kubernetes YAML** security auditor mapped to high-level CIS Benchmark categories.

## What It Checks

| Category | Checks |
| --- | --- |
| **Image Build Hygiene** | Unpinned / `:latest` image tags, remote `ADD` instructions, missing `HEALTHCHECK` |
| **Runtime Privilege Controls** | Root `USER` / `runAsUser: 0`, `privileged: true`, host network/PID/IPC sharing, Docker socket mounts, missing `readOnlyRootFilesystem` / `runAsNonRoot` / `allowPrivilegeEscalation: false` |
| **Secrets Management** | Potential hardcoded passwords, tokens, or API keys in `ENV` and manifest fields |
| **Resource & Network Hardening** | Missing CPU/memory resource limits |

## Quickstart

```bash
python container_bench_scan.py samples/
python container_bench_scan.py samples/ --fail-on HIGH --json
```

`--fail-on` sets the CI policy gate (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and returns exit code `1` when triggered.

## Run Tests

```bash
python -m unittest discover -v
```

## License

MIT
