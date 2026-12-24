"""vigil assess kali nmap-scan — typed wrapper around nmap inside the runtime."""
from __future__ import annotations

import sys

from assess.lib import runtime_route
from assess.lib.client import AssessError
from assess.lib.kali import (
    add_passthrough_args_flag,
    add_required_kali_flags,
    emit_result,
    extend_cmd_with_extra_args,
    kali_args_to_kwargs,
    kali_exec,
)


# nmap flags per --scan-type. `-sV` alone makes nmap pick its root default, a raw
# SYN scan, so the service-detection type keeps the TCP connect scan under it.
_SCAN_TYPE_FLAGS = {
    "sS": ("-sS",),
    "sT": ("-sT",),
    "sU": ("-sU",),
    "sV": ("-sT", "-sV"),
    "sn": ("-sn",),
}


def _syn_scan_blocker() -> str:
    """Why raw SYN probes cannot leave this runtime, or "" when nothing says so.

    Docker Desktop and rootless Docker both route container egress through a
    userland NAT that rebuilds connections from socket calls, so a raw SYN never
    reaches the target and nmap reports every port filtered/closed."""
    if runtime_route.detect_runtime().is_docker_desktop:
        return "the runtime is Docker Desktop, whose userland NAT does not deliver raw SYN probes"
    if "name=rootless" in runtime_route._docker_info_text():
        return (
            "Docker runs rootless here, and its userland NAT (RootlessKit/slirp4netns) "
            "does not deliver raw SYN probes"
        )
    return ""


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "nmap-scan",
        help="Run nmap inside the runtime container with audit recording.",
    )
    add_required_kali_flags(p)
    add_passthrough_args_flag(p)
    p.add_argument("--target", default="", help="Target host or CIDR. Optional when -iL is supplied.")
    p.add_argument("--ports", default="top-1000", help="Port spec: top-100 | top-1000 | -p- full | explicit list (e.g. 22,80,443).")
    p.add_argument("--scripts", default="", help="Comma-separated NSE scripts (e.g. default,vuln).")
    p.add_argument(
        "--scan-type",
        dest="scan_type",
        choices=["sS", "sT", "sU", "sV", "sn"],
        default="sT",
        help="nmap scan type. Default sT (TCP connect). sV runs the TCP connect scan "
             "with service detection (-sT -sV, like --service-detection). sS (raw SYN) is "
             "refused on Docker Desktop and rootless Docker: their userland NAT does not "
             "deliver raw SYN probes, so -sS would report 0 open ports on live hosts. Use "
             "sS only on a bridged-network Linux runtime with NET_RAW/NET_ADMIN.",
    )
    p.add_argument("--service-detection", dest="service_detection", action="store_true", help="Enable -sV.")
    p.add_argument("--os-detection", dest="os_detection", action="store_true", help="Enable -O.")
    p.add_argument("--max-rate", dest="max_rate", default="", help="--max-rate <pps>.")
    p.add_argument("--max-retries", dest="max_retries", default="", help="--max-retries N.")
    p.add_argument("--host-timeout", dest="host_timeout", default="", help="--host-timeout <duration>.")
    p.add_argument("-iL", dest="input_list", default="", help="-iL input list path (engagement-relative).")
    p.add_argument("-oA", dest="output_prefix", default="", help="-oA output prefix.")
    p.set_defaults(func=run)


def run(args) -> None:
    if not args.target and not args.input_list:
        print("nmap-scan: pass --target <host-or-cidr> or -iL <file>", file=sys.stderr)
        raise AssessError("missing --target or -iL")

    if args.scan_type == "sS":
        blocker = _syn_scan_blocker()
        if blocker:
            print(
                f"nmap-scan: --scan-type sS refused: {blocker}, so -sS would report 0 open "
                "ports on live hosts. Re-run with --scan-type sT (the default TCP connect "
                "scan), adding --service-detection for service versions.",
                file=sys.stderr,
            )
            raise AssessError("--scan-type sS cannot reach targets from this runtime")

    cmd: list[str] = ["nmap"]
    if args.scan_type:
        cmd.extend(_SCAN_TYPE_FLAGS[args.scan_type])
    if args.service_detection and "-sV" not in cmd:
        cmd.append("-sV")
    if args.os_detection:
        cmd.append("-O")
    if args.scripts:
        cmd.append(f"--script={args.scripts}")
    if args.max_rate:
        cmd.extend(["--max-rate", str(args.max_rate)])
    if args.max_retries:
        cmd.extend(["--max-retries", str(args.max_retries)])
    if args.host_timeout:
        cmd.extend(["--host-timeout", str(args.host_timeout)])
    if args.input_list:
        cmd.extend(["-iL", args.input_list])
    if args.output_prefix:
        cmd.extend(["-oA", args.output_prefix])

    if args.ports == "full":
        cmd.append("-p-")
    elif args.ports == "top-100":
        cmd.extend(["--top-ports", "100"])
    elif args.ports == "top-1000":
        cmd.extend(["--top-ports", "1000"])
    elif args.ports:
        cmd.extend(["-p", args.ports])

    extend_cmd_with_extra_args(cmd, args)
    if args.target:
        cmd.append(args.target)

    result = kali_exec(cmd, tool_name="nmap", **kali_args_to_kwargs(args))
    emit_result(result)
