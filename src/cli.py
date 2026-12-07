import argparse
import ipaddress
import logging
from pathlib import Path
from typing import List

try:
    from .orchestrator import run_assessment
except ImportError:
    from orchestrator import run_assessment


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab security assessment runner")
    parser.add_argument(
        "--allow-cidr",
        action="append",
        default=["172.30.0.0/24"],
        help="Permitted lab CIDR range (repeatable; default: 172.30.0.0/24)",
    )
    parser.add_argument(
        "--targets",
        nargs="+",
        required=True,
        help="Target IPs within allowed CIDRs",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate scope and plan steps without active checks",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("assessment_report.json"),
        help="Output report path",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return parser.parse_args(argv)


def is_in_allowlist(
    host: str, networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    allowed_nets = [
        ipaddress.ip_network(cidr, strict=False) for cidr in args.allow_cidr
    ]
    scoped_targets = [t for t in args.targets if is_in_allowlist(t, allowed_nets)]

    if not scoped_targets:
        logging.error("No targets matched the configured lab CIDR allowlist.")
        return 1

    run_assessment(
        targets=scoped_targets,
        subnet=args.allow_cidr[0],
        dry_run=args.dry_run,
        output_path=args.output,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())