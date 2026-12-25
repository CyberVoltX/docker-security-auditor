import yaml

def audit_compose(filepath: str) -> list[dict]:
    findings = []

    with open(filepath, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}

    services = data.get("services", {})
    for service_name, config in services.items():
        if not isinstance(config, dict):
            continue

        if config.get("privileged") is True:
            findings.append({
                "cis_id": "CIS 5.4",
                "severity": "CRITICAL",
                "location": f"Service: {service_name}",
                "issue": "Service runs with 'privileged: true'.",
                "fix": "Remove 'privileged: true' and use specific 'cap_add' rules."
            })

        if config.get("network_mode") == "host":
            findings.append({
                "cis_id": "CIS 5.9",
                "severity": "HIGH",
                "location": f"Service: {service_name}",
                "issue": "Service uses 'network_mode: host'.",
                "fix": "Use an isolated bridge network instead."
            })

        if config.get("pid") == "host":
            findings.append({
                "cis_id": "CIS 5.15",
                "severity": "HIGH",
                "location": f"Service: {service_name}",
                "issue": "Service shares the host PID namespace ('pid: host').",
                "fix": "Remove 'pid: host' to isolate host processes."
            })

        cap_add = config.get("cap_add") or []
        if any(cap in ("SYS_ADMIN", "CAP_SYS_ADMIN") for cap in cap_add):
            findings.append({
                "cis_id": "CIS 5.3",
                "severity": "CRITICAL",
                "location": f"Service: {service_name}",
                "issue": "Dangerous Linux capability 'SYS_ADMIN' is added.",
                "fix": "Remove 'SYS_ADMIN' from 'cap_add' to prevent container escapes."
            })

        volumes = config.get("volumes") or []
        for vol in volumes:
            vol_str = str(vol)
            if "/var/run/docker.sock" in vol_str:
                findings.append({
                    "cis_id": "CIS 5.31",
                    "severity": "CRITICAL",
                    "location": f"Service: {service_name}",
                    "issue": "Docker daemon socket (/var/run/docker.sock) is mounted.",
                    "fix": "Remove socket mount to prevent container escape to the host."
                })

            parts = vol_str.split(":")
            if len(parts) >= 2:
                host_path = parts[0].strip()
                mode = parts[2].strip() if len(parts) >= 3 else "rw"
                if "ro" not in mode and (host_path in ("/", "/etc") or host_path.startswith("/etc/")):
                    findings.append({
                        "cis_id": "CIS 5.5",
                        "severity": "CRITICAL",
                        "location": f"Service: {service_name}",
                        "issue": f"Sensitive host path '{host_path}' is mounted read-write.",
                        "fix": "Remove the host mount or append ':ro' for read-only access."
                    })

        deploy_limits = config.get("deploy", {}).get("resources", {}).get("limits", {})
        if not config.get("mem_limit") and not deploy_limits.get("memory"):
            findings.append({
                "cis_id": "CIS 5.10",
                "severity": "LOW",
                "location": f"Service: {service_name}",
                "issue": "No memory limit configured.",
                "fix": "Set 'deploy.resources.limits.memory' to prevent host exhaustion."
            })

    return findings
