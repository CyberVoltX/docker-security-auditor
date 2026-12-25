import docker

def audit_runtime() -> list[dict]:
    findings = []
    try:
        client = docker.from_env()
        containers = client.containers.list()
    except Exception as exc:
        return [{
            "cis_id": "N/A",
            "severity": "INFO",
            "location": "Docker Engine",
            "issue": f"Unable to connect to Docker daemon: {exc}",
            "fix": "Start Docker Desktop or the Docker service and retry."
        }]

    for container in containers:
        host_cfg = container.attrs.get("HostConfig", {})
        cfg = container.attrs.get("Config", {})
        mounts = container.attrs.get("Mounts", [])

        if host_cfg.get("Privileged"):
            findings.append({
                "cis_id": "CIS 5.4",
                "severity": "CRITICAL",
                "location": container.name,
                "issue": "Live container is running in --privileged mode.",
                "fix": "Recreate container without --privileged."
            })

        if host_cfg.get("NetworkMode") == "host":
            findings.append({
                "cis_id": "CIS 5.9",
                "severity": "HIGH",
                "location": container.name,
                "issue": "Live container shares the host network namespace (--network=host).",
                "fix": "Use an isolated bridge network instead of host networking."
            })

        if host_cfg.get("PidMode") == "host":
            findings.append({
                "cis_id": "CIS 5.15",
                "severity": "HIGH",
                "location": container.name,
                "issue": "Live container shares the host PID namespace (--pid=host).",
                "fix": "Remove '--pid=host' to isolate host processes from the container."
            })

        cap_add = host_cfg.get("CapAdd") or []
        if "SYS_ADMIN" in cap_add or "CAP_SYS_ADMIN" in cap_add:
            findings.append({
                "cis_id": "CIS 5.3",
                "severity": "CRITICAL",
                "location": container.name,
                "issue": "Dangerous Linux capability SYS_ADMIN is added to the container.",
                "fix": "Drop SYS_ADMIN and grant only minimal required capabilities."
            })

        for mount in mounts:
            source = mount.get("Source", "")
            is_rw = mount.get("RW", False)
            if is_rw and (source in ("/", "/etc") or source.startswith("/etc/")):
                findings.append({
                    "cis_id": "CIS 5.5",
                    "severity": "CRITICAL",
                    "location": container.name,
                    "issue": f"Sensitive host path '{source}' is mounted read-write.",
                    "fix": "Remove the host mount or restrict it to read-only (:ro)."
                })

        if not host_cfg.get("ReadonlyRootfs"):
            findings.append({
                "cis_id": "CIS 5.12",
                "severity": "MEDIUM",
                "location": container.name,
                "issue": "Root filesystem is writable.",
                "fix": "Run with '--read-only' and mount '/tmp' as tmpfs if needed."
            })

        user = cfg.get("User", "")
        if user in ("", "0", "root"):
            findings.append({
                "cis_id": "CIS 4.1",
                "severity": "HIGH",
                "location": container.name,
                "issue": "Container process is executing as root (UID 0).",
                "fix": "Specify a non-root UID via '--user 1000:1000' or in the Dockerfile."
            })

    return findings
