#!/usr/bin/env python3
"""Zero-dependency offline Dockerfile, docker-compose, and Kubernetes YAML auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Optional

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|token)",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    cis_category: str
    file: str
    line: int
    message: str
    remediation: str


def _is_placeholder(val: str) -> bool:
    v = val.strip().strip('"').strip("'")
    if not v or v.startswith("$") or "{{" in v or "<" in v:
        return True
    low = v.lower()
    return low in {"changeme", "placeholder", "example", "none", "null", "true", "false"}


def scan_dockerfile(path: Path) -> List[Finding]:
    findings: List[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    has_user = False
    last_user_root = False
    last_user_line = 1
    has_healthcheck = False
    fname = str(path)

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()

        if upper.startswith("FROM "):
            image = line.split(None, 1)[1].split(" AS ", 1)[0].split(" as ", 1)[0].strip()
            if image.lower() != "scratch" and "@sha256:" not in image:
                if ":" not in image.split("/")[-1] or image.endswith(":latest"):
                    findings.append(
                        Finding(
                            rule_id="CBS-DF-001",
                            severity="MEDIUM",
                            cis_category="Image Build Hygiene",
                            file=fname,
                            line=idx,
                            message=f"Base image '{image}' uses unpinned or ':latest' tag.",
                            remediation="Pin the base image to an explicit version tag or SHA-256 digest.",
                        )
                    )

        elif upper.startswith("USER "):
            has_user = True
            last_user_line = idx
            user_val = line.split(None, 1)[1].strip().split(":")[0].lower()
            last_user_root = user_val in {"root", "0"}

        elif upper.startswith("HEALTHCHECK "):
            has_healthcheck = True

        elif upper.startswith("ENV "):
            body = line[4:].strip()
            for part in re.split(r"\s+(?=[A-Za-z_][A-Za-z0-9_]*=)", body):
                if "=" in part:
                    key, val = part.split("=", 1)
                else:
                    tokens = part.split(None, 1)
                    if len(tokens) != 2:
                        continue
                    key, val = tokens
                if SECRET_KEY_RE.search(key) and not _is_placeholder(val):
                    findings.append(
                        Finding(
                            rule_id="CBS-DF-003",
                            severity="CRITICAL",
                            cis_category="Secrets Management",
                            file=fname,
                            line=idx,
                            message=f"Potential hardcoded secret in ENV '{key}'.",
                            remediation="Use BuildKit secrets, runtime env injection, or a secrets manager instead of baking secrets into image layers.",
                        )
                    )

        elif upper.startswith("ADD ") and ("http://" in line.lower() or "https://" in line.lower()):
            findings.append(
                Finding(
                    rule_id="CBS-DF-004",
                    severity="LOW",
                    cis_category="Image Build Hygiene",
                    file=fname,
                    line=idx,
                    message="ADD fetches a remote URL directly without integrity verification.",
                    remediation="Use curl/wget in a RUN step with checksum verification, or COPY local artifacts.",
                )
            )

    if not has_user:
        findings.append(
            Finding(
                rule_id="CBS-DF-002",
                severity="HIGH",
                cis_category="Runtime Privilege Controls",
                file=fname,
                line=1,
                message="Dockerfile does not specify a non-root USER (defaults to root).",
                remediation="Create and switch to a dedicated non-root USER before CMD/ENTRYPOINT.",
            )
        )
    elif last_user_root:
        findings.append(
            Finding(
                rule_id="CBS-DF-002",
                severity="HIGH",
                cis_category="Runtime Privilege Controls",
                file=fname,
                line=last_user_line,
                message="Final USER instruction runs the container as root (UID 0).",
                remediation="Switch the final USER to a non-root account.",
            )
        )

    if not has_healthcheck:
        findings.append(
            Finding(
                rule_id="CBS-DF-005",
                severity="LOW",
                cis_category="Image Build Hygiene",
                file=fname,
                line=1,
                message="No HEALTHCHECK instruction defined.",
                remediation="Add a HEALTHCHECK instruction to detect unhealthy containers.",
            )
        )

    return findings


def scan_yaml_manifest(path: Path) -> List[Finding]:
    """Lightweight line-based auditor for docker-compose and Kubernetes YAML manifests."""
    findings: List[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    fname = str(path)

    is_k8s = bool(re.search(r"^\s*apiVersion\s*:", text, re.MULTILINE)) and bool(
        re.search(r"^\s*kind\s*:", text, re.MULTILINE)
    )
    is_compose = bool(re.search(r"^\s*services\s*:", text, re.MULTILINE))

    has_readonly_fs = False
    has_resources_limits = False
    has_run_as_non_root = False
    has_allow_priv_esc_false = False

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        low = stripped.lower()

        # Image :latest or unpinned
        m_img = re.match(r"^-?\s*image\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if m_img:
            img = m_img.group(1).strip().strip('"').strip("'")
            if "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                findings.append(
                    Finding(
                        rule_id="CBS-YM-001",
                        severity="MEDIUM",
                        cis_category="Image Build Hygiene",
                        file=fname,
                        line=idx,
                        message=f"Container image '{img}' uses unpinned or ':latest' tag.",
                        remediation="Pin the image to an immutable tag or SHA-256 digest.",
                    )
                )

        # Privileged containers
        if re.match(r"^privileged\s*:\s*true\b", low):
            findings.append(
                Finding(
                    rule_id="CBS-YM-002",
                    severity="CRITICAL",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=idx,
                    message="Container runs with privileged: true.",
                    remediation="Remove privileged: true and grant only minimal required Linux capabilities.",
                )
            )

        # Host network / PID / IPC mounts
        if re.match(r"^(hostnetwork|hostpid|hostipc)\s*:\s*true\b", low) or re.match(
            r"^network_mode\s*:\s*[\"']?host[\"']?\b", low
        ):
            findings.append(
                Finding(
                    rule_id="CBS-YM-003",
                    severity="HIGH",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=idx,
                    message=f"Host namespace sharing enabled ({stripped}).",
                    remediation="Disable hostNetwork/hostPID/hostIPC or host network_mode unless strictly required.",
                )
            )

        # Docker socket mount
        if "/var/run/docker.sock" in low:
            findings.append(
                Finding(
                    rule_id="CBS-YM-004",
                    severity="CRITICAL",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=idx,
                    message="Container mounts the host Docker socket (/var/run/docker.sock).",
                    remediation="Avoid mounting the Docker socket inside workloads; it grants host-root equivalent control.",
                )
            )

        # Explicit root user
        if re.match(r"^runasuser\s*:\s*0\b", low) or re.match(r"^user\s*:\s*[\"']?(?:root|0)(?::|\b)", low):
            findings.append(
                Finding(
                    rule_id="CBS-YM-005",
                    severity="HIGH",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=idx,
                    message=f"Workload explicitly runs as root ({stripped}).",
                    remediation="Set a non-zero UID and enable runAsNonRoot: true.",
                )
            )

        # Secret-like key/value in YAML env
        m_kv = re.match(r"^(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+)$", stripped)
        if m_kv:
            key, val = m_kv.group(1), m_kv.group(2)
            if SECRET_KEY_RE.search(key) and key.lower() not in {"secret", "secretname", "secretkeyref", "secrets"}:
                if not _is_placeholder(val):
                    findings.append(
                        Finding(
                            rule_id="CBS-YM-006",
                            severity="CRITICAL",
                            cis_category="Secrets Management",
                            file=fname,
                            line=idx,
                            message=f"Potential hardcoded secret in manifest field '{key}'.",
                            remediation="Reference Kubernetes Secrets, Docker secrets, or an external secret store.",
                        )
                    )

        if re.match(r"^readonlyrootfilesystem\s*:\s*true\b", low) or re.match(r"^read_only\s*:\s*true\b", low):
            has_readonly_fs = True
        if re.match(r"^limits\s*:", low):
            has_resources_limits = True
        if re.match(r"^runasnonroot\s*:\s*true\b", low):
            has_run_as_non_root = True
        if re.match(r"^allowprivilegeescalation\s*:\s*false\b", low):
            has_allow_priv_esc_false = True

    if is_k8s or is_compose:
        if not has_readonly_fs:
            findings.append(
                Finding(
                    rule_id="CBS-YM-007",
                    severity="MEDIUM",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=1,
                    message="Missing readOnlyRootFilesystem: true (or read_only: true in compose).",
                    remediation="Mount the root filesystem read-only and use tmpfs/emptyDir for writable paths.",
                )
            )
        if not has_resources_limits:
            findings.append(
                Finding(
                    rule_id="CBS-YM-008",
                    severity="MEDIUM",
                    cis_category="Resource & Network Hardening",
                    file=fname,
                    line=1,
                    message="Missing CPU/memory resource limits.",
                    remediation="Define explicit CPU and memory limits to prevent noisy-neighbor exhaustion.",
                )
            )
    if is_k8s:
        if not has_run_as_non_root:
            findings.append(
                Finding(
                    rule_id="CBS-YM-009",
                    severity="HIGH",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=1,
                    message="Kubernetes manifest missing runAsNonRoot: true in securityContext.",
                    remediation="Set securityContext.runAsNonRoot: true at pod or container level.",
                )
            )
        if not has_allow_priv_esc_false:
            findings.append(
                Finding(
                    rule_id="CBS-YM-010",
                    severity="MEDIUM",
                    cis_category="Runtime Privilege Controls",
                    file=fname,
                    line=1,
                    message="Kubernetes manifest missing allowPrivilegeEscalation: false.",
                    remediation="Set container securityContext.allowPrivilegeEscalation: false.",
                )
            )

    return findings


def discover_targets(paths: Iterable[Path]) -> List[Path]:
    targets: List[Path] = []
    for p in paths:
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                name = child.name.lower()
                if (
                    name == "dockerfile"
                    or name.startswith("dockerfile.")
                    or name.endswith(".dockerfile")
                    or name.endswith((".yml", ".yaml"))
                ):
                    targets.append(child)
    return targets


def scan_paths(paths: Iterable[Path]) -> List[Finding]:
    all_findings: List[Finding] = []
    for target in discover_targets(paths):
        name = target.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            all_findings.extend(scan_dockerfile(target))
        elif name.endswith((".yml", ".yaml")):
            all_findings.extend(scan_yaml_manifest(target))
    return all_findings


def summarize(findings: List[Finding]) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {"total_findings": len(findings), "counts": counts}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline Dockerfile, docker-compose, and Kubernetes YAML auditor mapped to high-level CIS categories."
    )
    parser.add_argument("paths", nargs="+", type=Path, help="Files or directories to scan.")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Exit non-zero if any finding meets or exceeds this severity (default: HIGH).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    findings = scan_paths(args.paths)
    summary = summarize(findings)

    if args.json:
        print(json.dumps({"summary": summary, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"Scanned paths: {', '.join(str(p) for p in args.paths)}")
        print(f"Summary: {summary['total_findings']} findings {summary['counts']}")
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.cis_category}) {f.file}:{f.line} - {f.message}")
            print(f"  Fix: {f.remediation}")

    threshold = SEVERITY_RANK[args.fail_on]
    should_fail = any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    return 1 if should_fail else 0


if __name__ == "__main__":
    sys.exit(main())
