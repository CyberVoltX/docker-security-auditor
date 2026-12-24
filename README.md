# Automated Docker Security Auditor

A Python CLI security auditing tool that inspects static `Dockerfile` configurations, `docker-compose.yml` stacks, and live running containers via the Docker Engine API to detect common container misconfigurations and output color-coded remediation reports.

## Features
- **Static `Dockerfile` Audit (`-d`):** Flags unpinned `:latest` tags, hardcoded secrets in `ENV`/`ARG`, overly permissive `chmod 777` rules, and containers defaulting to `root`.
- **Docker Compose Audit (`-c`):** Detects `privileged: true`, mounted Docker sockets (`/var/run/docker.sock`), `network_mode: host`, and missing memory limits.
- **Live Container Runtime Audit (`-r`):** Connects to the local Docker daemon to inspect active containers for `--privileged` flags, writable root filesystems, and root execution (UID 0).
- **JSON Export (`--json`):** Outputs structured audit findings for CI/CD integration.

## Installation
```bash
git clone https://github.com
cd docker-security-auditor
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Audit sample vulnerable files and live containers
python audit.py -d samples/Dockerfile.bad -c samples/docker-compose.bad.yml -r --json report.json
```
