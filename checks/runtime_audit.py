import docker

def audit_runtime() -> list[dict]:
    findings = []
    try:
        client = docker.from_env()
        containers = client.containers.list()
    except Exception as exc:
        return [{
            "severity": "INFO",
            "location": "Docker Engine",
            "issue": f"Unable to connect to Docker daemon: {exc}",
            "fix": "Start Docker Desktop or the Docker service and retry."
        }]

    for container in containers:
        host_cfg = container.attrs.get("HostConfig", {})
        cfg = container.attrs.get("Config", {})

        if host_cfg.get("Privileged"):
            findings.append({
                "severity": "CRITICAL",
                "location": container.name,
                "issue": "Live container is running in --privileged mode.",
                "fix": "Recreate container without --privileged."
            })

        if not host_cfg.get("ReadonlyRootfs"):
            findings.append({
                "severity": "MEDIUM",
                "location": container.name,
                "issue": "Root filesystem is writable.",
                "fix": "Run with '--read-only' and mount '/tmp' as tmpfs if needed."
            })

        user = cfg.get("User", "")
        if user in ("", "0", "root"):
            findings.append({
                "severity": "HIGH",
                "location": container.name,
                "issue": "Container process is executing as root (UID 0).",
                "fix": "Specify a non-root UID via '--user 1000:1000' or in the Dockerfile."
            })

    return findings
