import tempfile
import unittest
from pathlib import Path

from container_bench_scan import scan_dockerfile, scan_yaml_manifest


class TestContainerBenchScan(unittest.TestCase):
    def test_insecure_dockerfile_flags_expected_rules(self) -> None:
        content = """FROM python:latest
ENV API_KEY=supersecretvalue123
USER root
ADD https://example.com/tool.tar.gz /tmp/
CMD ["python", "app.py"]
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Dockerfile"
            p.write_text(content, encoding="utf-8")
            ids = {f.rule_id for f in scan_dockerfile(p)}
        self.assertIn("CBS-DF-001", ids)
        self.assertIn("CBS-DF-002", ids)
        self.assertIn("CBS-DF-003", ids)
        self.assertIn("CBS-DF-004", ids)
        self.assertIn("CBS-DF-005", ids)

    def test_hardened_dockerfile_passes_cleanly(self) -> None:
        content = """FROM python:3.12-slim@sha256:0123456789abcdef
RUN useradd -r -u 10001 appuser
USER appuser
HEALTHCHECK CMD python -c "import sys; sys.exit(0)"
CMD ["python", "app.py"]
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Dockerfile"
            p.write_text(content, encoding="utf-8")
            findings = scan_dockerfile(p)
        self.assertEqual(findings, [])

    def test_insecure_k8s_manifest_flags_risks(self) -> None:
        content = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
          env:
            - DB_PASSWORD: prodpassword99
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "deploy.yaml"
            p.write_text(content, encoding="utf-8")
            ids = {f.rule_id for f in scan_yaml_manifest(p)}
        for expected in ("CBS-YM-001", "CBS-YM-002", "CBS-YM-003", "CBS-YM-005", "CBS-YM-006", "CBS-YM-007", "CBS-YM-008", "CBS-YM-009", "CBS-YM-010"):
            self.assertIn(expected, ids)


if __name__ == "__main__":
    unittest.main()
