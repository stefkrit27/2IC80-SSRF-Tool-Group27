import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

try:
    from .recon import scan_subnet
    from .reporter import write_reports
except ImportError:
    from recon import scan_subnet
    from reporter import write_reports

logger = logging.getLogger(__name__)

PORT_SERVICE_MAP: Dict[int, str] = {
    6379: "redis",
    2375: "docker",
    10250: "kubelet",
}


@dataclass
class Finding:
    target: str
    service: str
    port: int
    status: str
    posture_notes: str
    remediation: str
    details: Dict[str, Any] = field(default_factory=dict)


def evaluate_service(target: str, port: int, service_name: str) -> Finding:
    # Plug in service-specific posture checks or team modules here
    return Finding(
        target=target,
        service=service_name,
        port=port,
        status="open",
        posture_notes=f"TCP port {port} ({service_name}) reachable; verify auth and TLS posture.",
        remediation="Bind only to trusted interfaces, enforce authentication/TLS, and restrict network access.",
        details={"host": target, "port": port, "service": service_name},
    )


def run_assessment(
    targets: List[str],
    subnet: str,
    dry_run: bool,
    output_path: Path,
) -> List[Finding]:
    findings: List[Finding] = []

    if dry_run:
        for target in targets:
            logger.info("[DRY-RUN] Would scan %s within subnet %s", target, subnet)
            findings.append(
                Finding(
                    target=target,
                    service="planned",
                    port=0,
                    status="dry_run",
                    posture_notes="Skipped active scan due to --dry-run.",
                    remediation="Run without --dry-run on approved lab targets to collect findings.",
                )
            )
        write_reports(findings, output_path)
        return findings

    scanned = scan_subnet(subnet)
    target_set = set(targets)

    for host in targets:
        open_ports = scanned.get(host, [])
        if not open_ports:
            findings.append(
                Finding(
                    target=host,
                    service="none",
                    port=0,
                    status="no_target_ports",
                    posture_notes="No monitored management ports open in scan results.",
                    remediation="Confirm target IP and service status in the lab environment.",
                )
            )
            continue

        for port in open_ports:
            service_name = PORT_SERVICE_MAP.get(port, "unknown")
            try:
                findings.append(evaluate_service(host, port, service_name))
            except Exception as exc:
                logger.warning("Evaluation error on %s:%s (%s): %s", host, port, service_name, exc)
                findings.append(
                    Finding(
                        target=host,
                        service=service_name,
                        port=port,
                        status="error",
                        posture_notes=str(exc),
                        remediation="Inspect service availability and handler assumptions.",
                    )
                )

    # Log any additional live hosts discovered in the subnet outside the explicit target list
    extra_hosts = sorted(set(scanned.keys()) - target_set)
    if extra_hosts:
        logger.info("Other active lab hosts in %s (outside --targets): %s", subnet, extra_hosts)

    write_reports(findings, output_path)
    return findings