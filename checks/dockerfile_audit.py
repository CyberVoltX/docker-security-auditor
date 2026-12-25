import re

def audit_dockerfile(filepath: str) -> list[dict]:
    findings = []
    has_non_root_user = False

    with open(filepath, "r", encoding="utf-8") as file:
        lines = file.readlines()

    for line_num, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.upper().startswith("FROM ") and ":LATEST" in line.upper():
            findings.append({
                "cis_id": "CIS 4.7",
                "severity": "MEDIUM",
                "location": f"Line {line_num}",
                "issue": "Base image uses mutable ':latest' tag.",
                "fix": "Pin a specific version tag or SHA256 digest."
            })

        if re.match(r"^(ENV|ARG)\s+.*(PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\s*=", line, re.IGNORECASE):
            findings.append({
                "cis_id": "CIS 4.10",
                "severity": "HIGH",
                "location": f"Line {line_num}",
                "issue": "Hardcoded secret detected in ENV/ARG instruction.",
                "fix": "Inject secrets at runtime via Docker secrets or a vault."
            })

        if "chmod 777" in line:
            findings.append({
                "cis_id": "CIS 4.9",
                "severity": "HIGH",
                "location": f"Line {line_num}",
                "issue": "World-writable permissions set (chmod 777).",
                "fix": "Restrict permissions using least privilege (e.g., chmod 750)."
            })

        if line.upper().startswith("USER ") and "ROOT" not in line.upper():
            has_non_root_user = True

    if not has_non_root_user:
        findings.append({
            "cis_id": "CIS 4.1",
            "severity": "HIGH",
            "location": "Global",
            "issue": "Container defaults to 'root' user (no non-root USER instruction).",
            "fix": "Create a dedicated user and add 'USER appuser' before CMD."
        })

    return findings
