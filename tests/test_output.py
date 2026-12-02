import csv
import json
import socket
import subprocess
import sys
import os

import pytest

import netscan as n

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_csv_safe():
    assert n.csv_safe("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    for value in ("+1+1", "@SUM(A1)", "-2+3", "\tcmd"):
        assert n.csv_safe(value).startswith("'")
    for value in ("-", "-5", "-1.5", "printer", 42, True):
        assert n.csv_safe(value) == value


def make_report():
    host = n.Host(ip="10.0.0.5", name="=cmd|' /C calc'!A0", reachability="responsive")
    host.banners["web http://10.0.0.5/"] = "200 OK | Title=x"
    return n.ScanReport(subnet="10.0.0.0/24", profile="quick", started_at="s", completed_at="c",
                        elapsed_seconds=1.0, hosts={host.ip: host}, warnings=[], cancelled=False,
                        discovery_method="ARP", route=n.RouteInfo(None, None, None, False),
                        tcp_ports=[80], udp_ports=[])


def test_export_csv_escapes_device_text(tmp_path):
    opts = n.ScanOptions(subnet="10.0.0.0/24", profile="quick", tcp_ports=[80], udp_ports=[],
                         output=str(tmp_path / "scan"))
    path = n.export_csv(make_report(), opts)
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["Name"].startswith("'=")
    assert rows[0]["MAC"] == "-"
    assert [p.name for p in tmp_path.iterdir()] == ["scan.csv"]  # no temp files left


def test_export_json_roundtrip(tmp_path):
    opts = n.ScanOptions(subnet="10.0.0.0/24", profile="quick", tcp_ports=[80], udp_ports=[],
                         output=str(tmp_path / "scan.json"))
    path = n.export_json(make_report(), opts)
    data = json.load(open(path, encoding="utf-8"))
    assert data["schema_version"] == 2 and data["hosts"][0]["ip"] == "10.0.0.5"


def test_terminal_safe_strips_escapes():
    assert n.terminal_safe("ok\x1b[2Jbad") == "ok?[2Jbad"


# ---- headless CLI ---------------------------------------------------------------------

def run_cli(*args, timeout=60):
    return subprocess.run([sys.executable, os.path.join(ROOT, "netscan.py"), *args],
                          capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def test_interactive_mode_needs_terminal():
    result = run_cli("--profile", "quick")
    assert result.returncode == 2 and "--no-tui" in result.stderr


def test_headless_refuses_public_range():
    result = run_cli("--no-tui", "--network", "8.8.8.0/24", "--profile", "quick")
    assert result.returncode == 2 and "--allow-public" in result.stderr


def test_headless_refuses_large_scan_without_force():
    result = run_cli("--no-tui", "--network", "10.0.0.0/16", "--profile", "quick")
    assert result.returncode == 2 and "--force" in result.stderr


def test_headless_scan_of_loopback(tmp_path):
    if not os.path.exists("/proc/net/route"):
        pytest.skip("Linux networking required")
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    port = server.getsockname()[1]
    try:
        result = run_cli("--no-tui", "--network", "127.0.0.1/32", "--ports", str(port),
                         "--no-mdns", "--no-ssdp", "--no-oui", "--no-dns", "--json",
                         "--output", str(tmp_path / "out"))
    finally:
        server.close()
    assert result.returncode == 0, result.stderr
    assert "127.0.0.1" in result.stdout and f"{port}/t" in result.stdout
    data = json.load(open(tmp_path / "out.json", encoding="utf-8"))
    assert data["hosts"][0]["open_tcp_ports"] == [port]
