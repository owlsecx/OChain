from .net import *  # noqa: F401,F403
from . import net as _net
globals().update({k: v for k, v in vars(_net).items() if not k.startswith("__")})

#   MODULE 1 — NETWORK SCAN  [T1046]
# ══════════════════════════════════════════════════════════════════════════════

def module_scan(
    state:        SimState,
    network_cidr: str,
    ports:        List[int],
    limit_hosts:  Optional[int] = None,
    grab_banners: bool          = True,
    resolve_dns:  bool          = True,
) -> List[HostResult]:

    try:
        net = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError as e:
        err(f"Invalid network CIDR: {network_cidr} — {e}")
        return []

    guard_network(net)
    pcfg      = PROFILES[state.profile]
    local_ips = get_all_local_ips()

    section("Network Connectivity Scan  [T1046 · T1021]")
    nfo(f"Network : {net}   Ports : {len(ports)}   Profile : {state.profile}")
    nfo(f"Threads : {pcfg['max_threads']}   Timeout : {pcfg['connect_timeout']}s")
    print()

    log_event(state, "Scan", "scan",
              f"Connectivity discovery started on {net}",
              "Low", {"network": str(net), "ports": ports, "host_limit": limit_hosts})

    reachable: List[HostResult] = []
    lock  = threading.Lock()
    total_hosts = net.num_addresses - 2
    scanned     = [0]

    def worker(ip_str: str):
        if ip_str in local_ips:
            return
        open_ports = []
        banners    = {}
        for p in ports:
            try:
                if tcp_connect_probe(ip_str, p, pcfg["connect_timeout"]):
                    open_ports.append(p)
                    if grab_banners:
                        b = grab_banner(ip_str, p, 1.2)
                        if b:
                            banners[p] = b
                    log_event(state, "Scan", "remote_svc",
                              f"Reachable path {ip_str}:{p} ({COMMON_SERVICES.get(p, f'TCP/{p}')})",
                              "High",
                              {"target": ip_str, "port": p,
                               "service": COMMON_SERVICES.get(p, f"TCP/{p}"),
                               "banner": banners.get(p, "")},
                              print_event=not state.quiet)
            except Exception:
                pass
            jitter(pcfg)

        with lock:
            scanned[0] += 1
            if scanned[0] % 20 == 0:
                print(progress_bar(scanned[0], min(total_hosts, limit_hosts or total_hosts),
                                   label=f"{ip_str}"), end="\r", flush=True)

        if open_ports:
            hostname = resolve_hostname(ip_str) if resolve_dns else ""
            hr = HostResult(
                ip       = ip_str,
                hostname = hostname,
                services = [COMMON_SERVICES.get(p, f"TCP/{p}") for p in open_ports],
                ports    = open_ports,
                banners  = banners,
                os_hint  = detect_os_hint(open_ports),
            )
            with lock:
                reachable.append(hr)

    all_hosts = list(net.hosts()) if net.num_addresses <= 131072 else net.hosts()
    host_list: List[str] = []
    for ip in all_hosts:
        host_list.append(str(ip))
        if limit_hosts and len(host_list) >= limit_hosts:
            break

    with concurrent.futures.ThreadPoolExecutor(max_workers=pcfg["max_threads"]) as executor:
        futures = {executor.submit(worker, ip): ip for ip in host_list}
        for f in concurrent.futures.as_completed(futures):
            try:
                f.result()
            except Exception:
                pass

    print(" " * TERM_WIDTH, end="\r")  # clear progress line

    state.hosts.extend(reachable)

    if reachable:
        log_event(state, "Scan", "scan",
                  f"Reachable propagation paths found: {len(reachable)}", "High",
                  {"reachable_count": len(reachable)})
        section("Reachable Hosts")
        print("  " + color("│", C.YELLOW) + "  " +
              color("IP Address".ljust(18), C.CYAN) +
              color("Hostname".ljust(25), C.TEAL) +
              color("OS Hint".ljust(22), C.MAGENTA) +
              color("Services", C.WHITE))
        print("  " + color("│", C.YELLOW) + "  " + color("─" * (TERM_WIDTH - 8), C.DIM))
        for h in reachable[:30]:
            svc_str = "  ".join(h.services[:6])
            hn_str  = (h.hostname[:22] + "…") if len(h.hostname) > 22 else h.hostname
            print("  " + color("│", C.YELLOW) + "  " +
                  color(h.ip.ljust(18), C.CYAN) +
                  color(hn_str.ljust(25), C.TEAL) +
                  color(h.os_hint.ljust(22), C.MAGENTA) +
                  color(svc_str, C.RED))
        if len(reachable) > 30:
            nfo(f"… and {len(reachable) - 30} more hosts (see report)")
        if grab_banners:
            _print_banners(reachable)
    else:
        log_event(state, "Scan", "scan",
                  "No reachable propagation paths — segmentation appears effective", "Low",
                  {"network": str(net)})
        ok("No reachable propagation paths detected — good segmentation!")

    ok(f"Scan complete — {len(host_list)} hosts probed, {len(reachable)} reachable, "
       f"{sum(len(h.ports) for h in reachable)} open ports")
    return reachable

def _print_banners(hosts: List[HostResult]):
    banners_found = [(h.ip, p, b) for h in hosts for p, b in h.banners.items()]
    if not banners_found:
        return
    section("Service Banners")
    for ip, port, banner_str in banners_found[:20]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"{ip}:{port}".ljust(24), C.CYAN) +
              color(banner_str[:60], C.DIM))

# ══════════════════════════════════════════════════════════════════════════════
