import asyncio
import ipaddress
import time

import netscan as n


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def options(**changes):
    values = dict(subnet="10.0.0.0/24", profile="custom", tcp_ports=[22, 80], udp_ports=[])
    values.update(changes)
    return n.ScanOptions(**values)


def controller(opts):
    async def make():
        return n.ProbeController(opts, {}, [], asyncio.Event())
    return run(make())


# ---- timing ------------------------------------------------------------------------

def test_dropped_ports_do_not_inflate_host_timeout():
    probe = controller(options())
    for _ in range(5):
        probe.observe("10.0.0.5", "tcp", n.ProbeResult("no_response"))
    assert probe.timeout_for("10.0.0.5", "tcp") == n.DEFAULT_TCP_TIMEOUT


def test_retry_backs_off_per_attempt_only():
    probe = controller(options())
    assert probe.attempt_timeout("10.0.0.5", "tcp", 0) == n.DEFAULT_TCP_TIMEOUT
    assert probe.attempt_timeout("10.0.0.5", "tcp", 1) == n.DEFAULT_TCP_TIMEOUT * 2
    assert probe.attempt_timeout("10.0.0.5", "tcp", 3) == n.MAX_ADAPTIVE_TIMEOUT
    fixed = controller(options(adaptive_timeout=False, tcp_timeout=0.3))
    assert fixed.attempt_timeout("10.0.0.5", "tcp", 2) == 0.3


def test_measured_responses_still_adapt():
    probe = controller(options())
    for _ in range(4):
        probe.observe("10.0.0.5", "tcp", n.ProbeResult("refused", elapsed=0.01))
    assert probe.timeout_for("10.0.0.5", "tcp") == n.MIN_ADAPTIVE_TIMEOUT


# ---- discovery -------------------------------------------------------------------------

def test_discovery_probes_ports_in_parallel_without_retries(monkeypatch):
    calls = []

    async def fake_icmp(ip, use_raw, timeout):
        return False, None, ""

    async def fake_connect(ip, port, semaphore, timeout):
        calls.append(port)
        await asyncio.sleep(0.2)
        return n.ProbeResult("refused" if port == 9100 else "no_response", elapsed=0.2)

    monkeypatch.setattr(n, "icmp_ping", fake_icmp)
    monkeypatch.setattr(n, "tcp_connect", fake_connect)
    opts = options(max_retries=3)

    async def scenario():
        probe = n.ProbeController(opts, {}, [], asyncio.Event())
        started = time.monotonic()
        result = await n.hybrid_ping("10.0.0.7", probe.semaphore, opts, False, probe)
        return result, time.monotonic() - started

    result, elapsed = run(scenario())
    assert result.alive and result.method.startswith("TCP/9100")
    assert elapsed < 0.6  # sequential with retries would take seconds
    assert sorted(calls) == sorted(n.effective_discovery_ports(opts))  # one attempt each


def test_discovery_reports_no_response(monkeypatch):
    async def fake_icmp(ip, use_raw, timeout):
        return False, None, ""

    async def fake_connect(ip, port, semaphore, timeout):
        return n.ProbeResult("no_response")

    monkeypatch.setattr(n, "icmp_ping", fake_icmp)
    monkeypatch.setattr(n, "tcp_connect", fake_connect)
    opts = options()

    async def scenario():
        probe = n.ProbeController(opts, {}, [], asyncio.Event())
        return await n.hybrid_ping("10.0.0.8", probe.semaphore, opts, False, probe)

    assert run(scenario()).outcome == "no_response"


def test_fair_port_queue_yields_every_pair():
    async def scenario():
        queue = n.FairPortQueue(["a", "b", "c"], [1, 2], host_limit=2)
        seen = []
        while True:
            job = await queue.next()
            if job is None:
                return seen
            seen.append(job)
            await queue.complete(job[0])
    assert sorted(run(scenario())) == [(ip, port) for ip in "abc" for port in (1, 2)]


# ---- classification --------------------------------------------------------------------

def classify(name="", manufacturer="", tcp=(), udp=()):
    return n.classify_device(name, manufacturer, list(tcp), list(udp), [], [], "Unknown")


def test_classification_uses_whole_words():
    assert classify("(Panasonic Corporation)", "Panasonic Corporation", [80]) != "NAS/File server"
    assert classify("laptop", "MediaTek Inc.") != "Media/IoT device"
    assert classify("Nintendo Switch", "Nintendo Co.,Ltd") == "Game console"
    assert classify("Synology NAS", "Synology Incorporated") == "NAS/File server"
    assert classify("living room", "Roku, Inc.") == "Media/IoT device"
    assert classify("office", "Brother Industries", [9100]) == "Printer"


# ---- safety ------------------------------------------------------------------------

def test_local_network_detection():
    for value in ("192.168.1.0/24", "10.0.0.0/8", "172.16.5.0/24", "169.254.0.0/16", "100.100.0.0/16", "127.0.0.1/32"):
        assert n.is_local_network(ipaddress.ip_network(value)), value
    for value in ("8.8.8.0/24", "1.1.1.1/32", "100.0.0.0/8"):
        assert not n.is_local_network(ipaddress.ip_network(value)), value


def test_failed_subnet_detection_requires_network(monkeypatch):
    monkeypatch.setattr(n, "detect_local_subnet", lambda interface=None: None)
    args = n.parse_args(["--profile", "quick"])
    try:
        n.build_scan_options(args, None)
    except ValueError as exc:
        assert "--network" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_large_scan_estimate_excludes_discovery_retries():
    opts = options(tcp_ports=list(range(1, 11)), max_retries=1)
    hosts, attempts = n.scan_size(ipaddress.ip_network("10.0.0.0/30"), opts)
    assert hosts == 2
    assert attempts == 2 * len(n.effective_discovery_ports(opts)) + 2 * 10 * 2


# ---- comparison ------------------------------------------------------------------------

def report_with(host, completed="2026-01-01T00:00:00"):
    return n.ScanReport(subnet="10.0.0.0/24", profile="custom", started_at=completed, completed_at=completed,
                        elapsed_seconds=1.0, hosts={host.ip: host} if host else {}, warnings=[], cancelled=False,
                        discovery_method="ARP", route=n.RouteInfo("eth0", "10.0.0.1", None, True),
                        tcp_ports=[22, 80], udp_ports=[], discovery_complete=True)


def scanned_host(states):
    host = n.Host(ip="10.0.0.5", reachability="responsive", identification_complete=True)
    for port, state in states.items():
        host.tcp_results.record(port, n.ProbeResult(state))
    host.tcp_results.completed = len(states)
    n.update_host_observations(host, options(), "2026-01-01T00:00:00")
    return host


def test_compare_reports_distinguishes_refused_from_unanswered():
    old = scanned_host({22: "open", 80: "open"})
    new = scanned_host({22: "refused", 80: "no_response"})
    result = n.compare_reports(report_with(old), report_with(new)).hosts["10.0.0.5"]
    assert result.last_known_tcp_ports == [80]
    assert any("explicitly refused" in change for change in result.changes)
    assert any("closure not confirmed" in change for change in result.changes)


def test_compare_reports_missing_device_after_complete_arp():
    old = scanned_host({22: "open"})
    result = n.compare_reports(report_with(old), report_with(None)).hosts["10.0.0.5"]
    assert result.status == "NOT_OBSERVED" and result.last_known_tcp_ports == [22]
