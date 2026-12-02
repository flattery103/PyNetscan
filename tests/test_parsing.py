import asyncio
import struct

import pytest

import netscan as n


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ---- ports ------------------------------------------------------------------

def test_parse_ports_list_ranges_and_dedup():
    assert n.parse_ports_list("22, 80,443,8000-8002,80") == [22, 80, 443, 8000, 8001, 8002]
    assert n.parse_ports_list("10-8") == [8, 9, 10]
    assert n.parse_ports_list("") == []


@pytest.mark.parametrize("value", ["0", "65536", "abc", "1-70000", "5-x"])
def test_parse_ports_list_rejects_invalid(value):
    with pytest.raises(ValueError):
        n.parse_ports_list(value)


def test_compact_ranges():
    assert n.compact_ranges([5, 1, 2, 3, 9, 10]) == "1-3,5,9-10"
    assert n.compact_ranges([]) == ""


# ---- OUI --------------------------------------------------------------------

def test_parse_ieee_and_longest_prefix_lookup():
    csv_text = "﻿Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,Acme Corp,Somewhere\n"
    mappings = n.parse_oui_data(csv_text, "ieee")
    assert mappings == {"001122": "Acme Corp"}
    mappings["0011223"] = "Acme Subsidiary"
    assert n.oui_lookup("00:11:22:33:44:55", mappings) == "Acme Subsidiary"
    assert n.oui_lookup("00-11-22-AA-44-55", mappings) == "Acme Corp"
    assert n.oui_lookup("not a mac", mappings) == "-"


def test_parse_wireshark_masks():
    text = "# comment\n00:11:22\tAcme\tAcme Corporation\n00:55:DA:50:00:00/28\tSmall\tSmall Vendor\n"
    assert n.parse_oui_data(text, "wireshark") == {"001122": "Acme Corporation", "0055DA5": "Small Vendor"}


def test_parse_oui_rejects_html_block_page():
    with pytest.raises(ValueError):
        n.parse_oui_data("<html>blocked</html>", "ieee")


# ---- DNS / UDP validation -----------------------------------------------------

def test_dns_name_compression_and_cycle():
    data = b"\x00" * 12 + b"\x03foo\x03bar\x00" + b"\xc0\x0c"
    assert n.dns_name(data, 12) == (b"foo.bar", 21)
    assert n.dns_name(data, 21) == (b"foo.bar", 23)
    with pytest.raises(ValueError):
        n.dns_name(b"\x00" * 12 + b"\xc0\x0c", 12)


def test_dns_udp_validation_matches_transaction():
    request = n.make_udp_request(53)
    reply = request.token + struct.pack("!H", 0x8080) + request.payload[4:]
    assert n.validate_udp_response(request, reply)[0] is True
    wrong = b"\x00\x00" + reply[2:] if request.token != b"\x00\x00" else b"\x00\x01" + reply[2:]
    assert n.validate_udp_response(request, wrong)[0] is False


def test_generic_udp_reply_is_unverified():
    request = n.make_udp_request(9999)
    assert n.validate_udp_response(request, b"anything") == (
        False, "Generic UDP reply; application protocol was not verified")


# ---- reverse DNS ----------------------------------------------------------------

def ptr_answer(ip, tid, name=b"\x07printer\x03lan\x00", rcode=0):
    query = n.build_ptr_query(ip, tid)
    header = tid + struct.pack("!HHHHH", 0x8180 | rcode, 1, 1, 0, 0)
    question = query[12:]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 60, len(name)) + name
    return header + question + answer


def test_ptr_query_and_response_parse():
    tid = b"\x12\x34"
    query = n.build_ptr_query("192.168.1.20", tid)
    assert b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00" in query
    assert n.parse_ptr_response(ptr_answer("192.168.1.20", tid), "192.168.1.20", tid) == "printer.lan"
    # Wrong transaction id or a reply for a different address is rejected.
    assert n.parse_ptr_response(ptr_answer("192.168.1.20", tid), "192.168.1.20", b"\x00\x00") is None
    assert n.parse_ptr_response(ptr_answer("192.168.1.21", tid), "192.168.1.20", tid) is None
    # NXDOMAIN is a valid reply without a name.
    assert n.parse_ptr_response(ptr_answer("192.168.1.20", tid, rcode=3), "192.168.1.20", tid) == ""


def test_resolv_conf_and_hosts_parsing(tmp_path):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# c\nnameserver 10.0.0.1\nnameserver fe80::1\nnameserver 10.0.0.1\nnameserver 10.0.0.2 # x\n")
    assert n.system_nameservers(str(resolv)) == ["10.0.0.1", "10.0.0.2"]
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n192.168.1.5 nas nas.lan\n::1 ip6-localhost\n")
    assert n.hosts_file_names(str(hosts)) == {"127.0.0.1": "localhost", "192.168.1.5": "nas"}


def test_reverse_resolver_reports_timeouts(monkeypatch):
    async def no_reply(ip, nameserver, timeout):
        return None
    monkeypatch.setattr(n, "ptr_lookup", no_reply)
    resolver = n.ReverseResolver(timeout=0.01, nameservers=["10.0.0.1"], hosts={"10.0.0.9": "fromhosts"})
    assert run(resolver.lookup("10.0.0.9")) == "fromhosts"
    assert run(resolver.lookup("10.0.0.10")) == "-"
    assert "1 lookup(s) got no reply" in resolver.warning()


def test_ptr_lookup_against_local_udp_server(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()

        class Server(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(b"garbage", addr)  # ignored, keeps waiting
                self.transport.sendto(ptr_answer("10.1.2.3", data[:2]), addr)

        transport, _ = await loop.create_datagram_endpoint(Server, local_addr=("127.0.0.1", 0))
        port = transport.get_extra_info("sockname")[1]
        real_connect = n.socket.socket.connect

        class PortSocket(n.socket.socket):
            def connect(self, address):
                return real_connect(self, (address[0], port))

        monkeypatch.setattr(n.socket, "socket", PortSocket)
        try:
            return await n.ptr_lookup("10.1.2.3", "127.0.0.1", 1.0)
        finally:
            transport.close()

    assert run(scenario()) == "printer.lan"


# ---- HTTP / web identification ---------------------------------------------------

@pytest.mark.parametrize("url", [
    "ftp://10.0.0.1/", "http://user:pw@10.0.0.1/", "http://10.0.0.1/\x00", "http://[::1]/",
    "http://10.0.0.1\\evil/", "http://bad_host/",
])
def test_canonical_web_url_rejects_unsafe(url):
    with pytest.raises(ValueError):
        n.canonical_web_url(url)


def test_canonical_web_url_joins_relative():
    assert n.canonical_web_url("/login?x=1", "http://10.0.0.1:8080/a/b") == "http://10.0.0.1:8080/login?x=1"


def test_redact_web_url_hides_query():
    assert n.redact_web_url("https://h/p?token=1#f") == "https://h/p?[query-redacted]"


def test_meraki_alias_requires_matching_mac():
    url = "https://aabbccddeeff.devices.meraki.direct:8092/"
    assert n.meraki_redirect_matches(url, "AA:BB:CC:DD:EE:FF")
    assert not n.meraki_redirect_matches(url, "AA:BB:CC:DD:EE:00")


def read_inventory(raw: bytes):
    async def scenario():
        reader = asyncio.StreamReader()
        reader.feed_data(raw)
        reader.feed_eof()
        return await n.read_http_inventory(reader)
    return run(scenario())


def test_read_http_inventory_title_and_redirect():
    page = read_inventory(b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 34\r\n\r\n<html><title>QNAP NAS</title></ht")
    assert page["status"] == 200 and page["title"] == "QNAP NAS"
    redirect = read_inventory(b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n")
    assert redirect["location_raw"] == "/login"


def test_read_http_inventory_chunked_and_duplicates():
    page = read_inventory(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                          b"7\r\n<title>\r\n5\r\nHello\r\n8\r\n</title>\r\n0\r\n\r\n")
    assert page["title"] == "Hello"
    with pytest.raises(ValueError):
        read_inventory(b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n")
