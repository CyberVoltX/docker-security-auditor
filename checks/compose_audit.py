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
                "severity": "CRITICAL",
                "location": f"Service: {service_name}",
                "issue": "Service runs with 'privileged: true'.",
                "fix": "Remove 'privileged: true' and use specific 'cap_add' rules."
            })

        volumes = config.get("volumes") or []
        for vol in volumes:
            if "/var/run/docker.sock" in str(vol):
                findings.append({
                    "severity": "CRITICAL",
                    "location": f"Service: {service_name}",
                    "issue": "Docker daemon socket (/var/run/docker.sock) is mounted.",
                    "fix": "Remove socket mount to prevent container escape to the host."
                })

        if config.get("network_mode") == "host":
            findings.append({
                "severity": "HIGH",
                "location": f"Service: {service_name}",
                "issue": "Service uses 'network_mode: host'.",
                "fix": "Use an isolated bridge network instead."
            })

        deploy_limits = config.get("deploy", {}).get("resources", {}).get("limits", {})
        if not config.get("mem_limit") and not deploy_limits.get("memory"):
            findings.append({
                "severity": "LOW",
                "location": f"Service: {service_name}",
                "issue": "No memory limit configured.",
                "fix": "Set 'deploy.resources.limits.memory' to prevent host exhaustion."
            })

    return findings
