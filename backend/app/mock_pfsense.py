"""A small stateful mock of the pfSense REST API package (pfREST /api/v2).

Used for local development, demos and integration tests. Two independent virtual
firewalls are exposed, selected by API key:

    X-API-Key: mock-core-key  -> DC1 Core Firewall (pfSense 2.7.2)
    X-API-Key: mock-edge-key  -> Office Branch Firewall (pfSense 2.7.1)

Run standalone:  uvicorn app.mock_pfsense:app --host 0.0.0.0 --port 8100
"""

from __future__ import annotations

import copy
import base64
import json
import math
import random
import secrets
import time
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


# --------------------------------------------------------------------------- helpers


def _ok(data: Any) -> JSONResponse:
    return JSONResponse(
        {
            "code": 200,
            "status": "ok",
            "response_id": "SUCCESS",
            "message": "",
            "data": data,
        }
    )


def _iface(
    name: str,
    descr: str,
    hwif: str,
    mac: str,
    ip: str,
    subnet: int,
    gateway: str | None = None,
    media: str = "1000baseT <full-duplex>",
    inbytes: int = 0,
    outbytes: int = 0,
) -> dict[str, Any]:
    return {
        "name": name,
        "descr": descr,
        "hwif": hwif,
        "macaddr": mac,
        "mtu": "1500",
        "enable": True,
        "status": "up",
        "ipaddr": ip,
        "subnet": str(subnet),
        "linklocal": "",
        "ipaddrv6": "",
        "subnetv6": "",
        "inerrs": 0,
        "outerrs": 0,
        "collisions": 0,
        "inbytes": inbytes,
        "inbytespass": inbytes,
        "outbytes": outbytes,
        "outbytespass": outbytes,
        "inpkts": inbytes // 700,
        "inpktspass": inbytes // 700,
        "outpkts": outbytes // 700,
        "outpktspass": outbytes // 700,
        "dhcplink": "",
        "media": media,
        "gateway": gateway or "",
        "gatewayv6": "",
    }


def _rule(
    *,
    type_: str = "pass",
    interface: list[str],
    ipprotocol: str = "inet",
    protocol: str = "any",
    source: str = "any",
    source_port: str | None = None,
    destination: str = "any",
    destination_port: str | None = None,
    descr: str = "",
    disabled: bool = False,
    log: bool = False,
    tracker: int,
    floating: bool = False,
    direction: str | None = None,
) -> dict[str, Any]:
    return {
        "type": type_,
        "interface": interface,
        "ipprotocol": ipprotocol,
        "protocol": protocol,
        "source": source,
        "source_port": source_port,
        "destination": destination,
        "destination_port": destination_port,
        "descr": descr,
        "disabled": disabled,
        "log": log,
        "statetype": "keep state",
        "floating": floating,
        "quick": True,
        "direction": direction or "in",
        "tracker": tracker,
        "created_time": 1700000000 + tracker,
        "created_by": "admin@10.10.0.5",
        "updated_time": 1700000000 + tracker,
        "updated_by": "admin@10.10.0.5",
    }


def _alias(alias_id: int, name: str, type_: str, descr: str, address: list[str], detail: list[str]) -> dict[str, Any]:
    return {
        "id": alias_id,
        "name": name,
        "type": type_,
        "descr": descr,
        "address": address,
        "detail": detail,
    }


PACKAGE_CATALOG: dict[str, dict[str, Any]] = {
    "pfSense-pkg-RESTAPI": {
        "name": "pfSense-pkg-RESTAPI",
        "shortname": "RESTAPI",
        "descr": "REST and GraphQL API package for pfSense",
        "version": "2.7.2",
        "deps": [],
    },
    "pfSense-pkg-OpenVPN-client-export": {
        "name": "pfSense-pkg-OpenVPN-client-export",
        "shortname": "OpenVPN-client-export",
        "descr": "OpenVPN Client Export Utility",
        "version": "1.6.4",
        "deps": [],
    },
    "pfSense-pkg-Suricata": {
        "name": "pfSense-pkg-Suricata",
        "shortname": "Suricata",
        "descr": "Suricata IDS/IPS",
        "version": "7.0.7",
        "deps": [],
    },
    "pfSense-pkg-haproxy": {
        "name": "pfSense-pkg-haproxy",
        "shortname": "haproxy",
        "descr": "HAProxy load balancer",
        "version": "0.8.9",
        "deps": [],
    },
    "pfSense-pkg-WireGuard": {
        "name": "pfSense-pkg-WireGuard",
        "shortname": "WireGuard",
        "descr": "WireGuard VPN",
        "version": "1.0.9",
        "deps": [],
    },
    "pfSense-pkg-ntopng": {
        "name": "pfSense-pkg-ntopng",
        "shortname": "ntopng",
        "descr": "ntopng Network Traffic Monitor",
        "version": "5.2.3",
        "deps": [],
    },
    "pfSense-pkg-Zabbix-agent": {
        "name": "pfSense-pkg-Zabbix-agent",
        "shortname": "zabbix-agent",
        "descr": "Zabbix Agent 7.0",
        "version": "7.0.5",
        "deps": [],
    },
    "pfSense-pkg-Zabbix-proxy": {
        "name": "pfSense-pkg-Zabbix-proxy",
        "shortname": "zabbix-proxy",
        "descr": "Zabbix Proxy 7.0",
        "version": "7.0.5",
        "deps": [],
    },
}

ALLOWED_COMMANDS = {"cat /conf/config.xml"}


def _seed_core() -> dict[str, Any]:
    peers = [
        {
            "tunnel_device": "wg0",
            "public_key": "OFFICEPUBKEY000000000000000000000000000000000=",
            "preshared_key": "",
            "endpoint": "198.51.100.10:51820",
            "allowed_ips": ["192.168.10.0/24", "10.8.0.0/24"],
            "latest_handshake": int(time.time()) - 42,
            "transfer_rx": 8421337,
            "transfer_tx": 19283746,
            "persistent_keepalive": "25",
            "descr": "Office branch",
        }
    ]
    return {
        "hostname": "fw-dc1",
        "domain": "example.local",
        "platform": "pfSense",
        "serial": "MOCK-CORE-0001",
        "version": {
            "version": "2.7.2-RELEASE",
            "base": "2.7.2",
            "patch": "0",
            "buildtime": "2023-12-01 22:02:00",
        },
        "uptime": "12 days, 4 hours, 31 minutes",
        "cpu_base": 23.0,
        "cpu_amp": 4.0,
        "cpu_count": 4,
        "cpu_load_avg": [0.42, 0.35, 0.30],
        "cpu_model": "Intel(R) Xeon(R) E-2224 CPU @ 3.40GHz",
        "mbuf_usage": 8.2,
        "mem_usage": 41.0,
        "swap_usage": 2.0,
        "disk_usage": 13.0,
        "temp_c": 43.0,
        "interfaces": [
            _iface("wan", "WAN (ISP)", "igb0", "00:08:a2:0c:aa:01", "203.0.113.2", 24, "203.0.113.1", inbytes=8_123_456_789, outbytes=2_345_678_901),
            _iface("lan", "LAN (Core)", "igb1", "00:08:a2:0c:aa:02", "10.10.0.1", 24, inbytes=12_345_678_901, outbytes=9_876_543_210),
            _iface("opt1", "DMZ", "igb2", "00:08:a2:0c:aa:03", "10.20.0.1", 24, inbytes=1_234_567_890, outbytes=2_345_678_901),
            _iface("opt2", "VPN", "igb3", "00:08:a2:0c:aa:04", "10.8.0.1", 24, inbytes=456_789_012, outbytes=789_012_345),
        ],
        "vlans": [
            {"if": "igb1", "tag": 10, "vlanif": "igb1.10", "pcp": 0, "descr": "LAN VLAN 10"},
            {"if": "igb1", "tag": 20, "vlanif": "igb1.20", "pcp": 0, "descr": "Guest VLAN 20"},
            {"if": "igb2", "tag": 30, "vlanif": "igb2.30", "pcp": 0, "descr": "DMZ VLAN 30"},
        ],
        "static_routes": [
            {"network": "192.168.50.0/24", "gateway": "WAN_DHCP", "descr": "Partner network", "disabled": False},
            {"network": "172.16.0.0/16", "gateway": "LTE_FAILOVER", "descr": "Remote sites", "disabled": False},
            {"network": "172.16.5.0/24", "gateway": "WAN_DHCP", "descr": "Overlapping test route", "disabled": False},
            {"network": "10.99.0.0/24", "gateway": "WAN_DHCP", "descr": "Old disabled route", "disabled": True},
        ],
        "gateways": [
            {"name": "WAN_DHCP", "srcip": "203.0.113.2", "monitorip": "203.0.113.1", "delay": 8.2, "stddev": 1.1, "loss": 0.0, "status": "online", "substatus": "none"},
            {"name": "LTE_FAILOVER", "srcip": "10.20.0.254", "monitorip": "8.8.8.8", "delay": 31.4, "stddev": 4.7, "loss": 0.0, "status": "online", "substatus": "none"},
        ],
        "services": [
            {"name": "dhcpd", "action": "dhcpd", "description": "DHCP Server", "enabled": True, "status": True},
            {"name": "unbound", "action": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
            {"name": "openvpn", "action": "openvpn", "description": "OpenVPN", "enabled": True, "status": True},
            {"name": "wireguard", "action": "wireguard", "description": "WireGuard", "enabled": True, "status": True},
            {"name": "ntpd", "action": "ntpd", "description": "NTP Daemon", "enabled": True, "status": True},
        ],
        "carp": {"enable": False, "maintenance_mode": False},
        "aliases": [
            _alias(0, "WEB_SERVERS", "host", "Web servers in DMZ", ["10.20.0.10", "10.20.0.11"], ["Web-01", "Web-02"]),
            _alias(1, "ALLOWED_ADMINS", "network", "Admin networks", ["10.10.50.0/24", "192.168.50.0/24"], ["HQ", "VPN"]),
            _alias(2, "WEB_PORTS", "port", "Web ports", ["80", "443", "8443"], ["HTTP", "HTTPS", "Alt HTTPS"]),
        ],
        "rules": [
            _rule(interface=["lan"], source="lan", destination="any", descr="Default allow LAN to any rule", tracker=1001),
            _rule(interface=["lan"], protocol="tcp", source="lan", destination="any", destination_port="443", descr="Allow LAN to HTTPS", log=True, tracker=1002),
            _rule(interface=["wan"], protocol="tcp", source="any", destination="WEB_SERVERS", destination_port="WEB_PORTS", descr="Publish web servers in DMZ", log=True, tracker=1003),
            _rule(type_="block", interface=["wan"], protocol="tcp", source="any", destination="10.10.0.50", destination_port="3389", descr="Block RDP from WAN", log=True, tracker=1004),
            _rule(interface=["opt1"], protocol="tcp", source="opt1", destination="ALLOWED_ADMINS", destination_port="443", descr="DMZ to admin networks over HTTPS", tracker=1005),
            _rule(interface=["lan"], protocol="tcp", source="lan", destination="any", destination_port="8080", descr="Temporary dev rule", disabled=True, tracker=1006),
        ],
        "ipsec": [
            {
                "con_id": "con1",
                "uniqueid": 1,
                "version": 2,
                "state": "ESTABLISHED",
                "local_host": "203.0.113.2",
                "local_port": "500",
                "local_id": "203.0.113.2",
                "remote_host": "198.51.100.2",
                "remote_port": "500",
                "remote_id": "198.51.100.2",
                "initiator_spi": "a1b2c3d4e5f6a7b8",
                "responder_spi": "b8a7f6e5d4c3b2a1",
                "nat_remote": False,
                "nat_any": False,
                "encr_alg": "AES_GCM_16",
                "encr_keysize": 128,
                "integ_alg": "AES_GCM_16",
                "prf_alg": "SHA256",
                "dh_group": "14",
                "established": 86400,
                "rekey_time": 3600,
                "child_sas": [
                    {
                        "name": "con1",
                        "uniqueid": 1,
                        "reqid": 1,
                        "state": "INSTALLED",
                        "mode": "TUNNEL",
                        "protocol": "ESP",
                        "encap": True,
                        "spi_in": "0x1234abcd",
                        "spi_out": "0xabcd1234",
                        "encr_alg": "AES_GCM_16",
                        "encr_keysize": 128,
                        "integ_alg": "AES_GCM_16",
                        "dh_group": "14",
                        "bytes_in": 123_456_789,
                        "bytes_out": 98_765_432,
                        "packets_in": 100_000,
                        "packets_out": 90_000,
                        "use_in": 1000,
                        "use_out": 900,
                        "rekey_time": 3600,
                        "life_time": 28800,
                        "install_time": 86400,
                        "local_ts": ["10.10.0.0/16"],
                        "remote_ts": ["192.168.100.0/24"],
                    }
                ],
            }
        ],
        "ovpn_servers": [
            {
                "name": "OpenVPN Server (UDP:1194)",
                "mode": "server",
                "port": "1194",
                "vpnid": 1,
                "mgmt": "127.0.0.1:7505",
                "conns": [
                    {
                        "common_name": "alice",
                        "remote_host": "198.51.100.23",
                        "virtual_addr": "10.8.0.2",
                        "bytes_received": 845_120,
                        "bytes_sent": 2_845_120,
                        "connect_time": int(time.time()) - 5400,
                    },
                    {
                        "common_name": "bob",
                        "remote_host": "198.51.100.44",
                        "virtual_addr": "10.8.0.3",
                        "bytes_received": 128_000,
                        "bytes_sent": 540_000,
                        "connect_time": int(time.time()) - 900,
                    },
                ],
                "routes": [{"common_name": "alice", "remote_host": "10.10.0.0/24"}],
            }
        ],
        "ovpn_clients": [],
        "wg_peers": peers,
        "wg_tunnels": [
            {
                "name": "wg0",
                "status": "up",
                "public_key": "COREPUBKEY000000000000000000000000000000000000=",
                "listen_port": "51820",
                "mtu": 1420,
                "transfer_rx": 19_283_746,
                "transfer_tx": 8_421_337,
                "inpkts": 38_000,
                "outpkts": 31_000,
                "descr": "Site-to-site DC1-Office",
                "peers": peers,
            }
        ],
        "installed": {
            "pfSense-pkg-RESTAPI": "2.7.2",
            "pfSense-pkg-OpenVPN-client-export": "1.6.2",
            "pfSense-pkg-haproxy": "0.8.9",
        },
        "package_configs": {},
        "url_aliases": [
            {
                "name": "DYNAMIC_SUBNETS",
                "type": "urltable",
                "descr": "Dynamic subnets from URL table",
                "url": "https://example.com/pfleet/subnets.txt",
                "updatefreq": "7",
            }
        ],
        "firewall_logs": [],
        "log_seq": 0,
        "auth_logs": [],
        "auth_seq": 0,
        "log_settings": {
            "enableremotelogging": False,
            "ipprotocol": "ipv4",
            "sourceip": "",
            "remoteserver": "",
            "remoteserver2": "",
            "remoteserver3": "",
            "logall": False,
            "filter": True,
            "dhcp": True,
            "auth": True,
            "portalauth": False,
            "vpn": True,
            "dpinger": True,
            "hostapd": False,
            "system": True,
            "resolver": True,
            "ppp": False,
            "routing": False,
            "ntpd": True,
            "logconfigchanges": True,
        },
        "port_forwards": [
            {
                "interface": "wan",
                "ipprotocol": "inet",
                "protocol": "tcp",
                "source": "any",
                "source_port": None,
                "destination": "wanip",
                "destination_port": "443",
                "target": "10.20.0.10",
                "local_port": "443",
                "disabled": False,
                "nordr": False,
                "nosync": False,
                "descr": "Publish DMZ web server (HTTPS)",
                "natreflection": None,
                "associated_rule_id": "",
                "created_time": 1700000001,
                "created_by": "admin@10.10.0.5",
                "updated_time": 1700000001,
                "updated_by": "admin@10.10.0.5",
            },
            {
                "interface": "wan",
                "ipprotocol": "inet",
                "protocol": "tcp",
                "source": "ALLOWED_ADMINS",
                "source_port": None,
                "destination": "wanip",
                "destination_port": "2222",
                "target": "10.10.0.50",
                "local_port": "22",
                "disabled": False,
                "nordr": False,
                "nosync": False,
                "descr": "SSH jump host (admin networks only)",
                "natreflection": None,
                "associated_rule_id": "",
                "created_time": 1700000002,
                "created_by": "admin@10.10.0.5",
                "updated_time": 1700000002,
                "updated_by": "admin@10.10.0.5",
            },
        ],
        "applied": True,
    }


def _seed_edge() -> dict[str, Any]:
    peers = [
        {
            "tunnel_device": "wg0",
            "public_key": "COREPUBKEY000000000000000000000000000000000000=",
            "preshared_key": "",
            "endpoint": "203.0.113.2:51820",
            "allowed_ips": ["10.10.0.0/16"],
            "latest_handshake": int(time.time()) - 65,
            "transfer_rx": 8_421_337,
            "transfer_tx": 19_283_746,
            "persistent_keepalive": "25",
            "descr": "Headquarters",
        }
    ]
    return {
        "hostname": "fw-office",
        "domain": "branch.example.local",
        "platform": "pfSense",
        "serial": "MOCK-EDGE-0002",
        "version": {
            "version": "2.7.1-RELEASE",
            "base": "2.7.1",
            "patch": "0",
            "buildtime": "2023-06-16 14:05:00",
        },
        "uptime": "3 days, 11 hours, 12 minutes",
        "cpu_base": 8.0,
        "cpu_amp": 2.0,
        "cpu_count": 2,
        "cpu_load_avg": [0.12, 0.10, 0.08],
        "cpu_model": "Intel(R) Celeron(R) J4125 CPU @ 2.00GHz",
        "mbuf_usage": 4.1,
        "mem_usage": 35.0,
        "swap_usage": 0.0,
        "disk_usage": 22.0,
        "temp_c": 38.0,
        "interfaces": [
            _iface("wan", "WAN (ISP)", "igb0", "00:08:a2:0c:bb:01", "198.51.100.10", 24, "198.51.100.1", inbytes=2_345_678_901, outbytes=1_234_567_890),
            _iface("lan", "LAN (Office)", "igb1", "00:08:a2:0c:bb:02", "192.168.10.1", 24, inbytes=3_456_789_012, outbytes=2_345_678_901),
            _iface("opt1", "Wi-Fi", "igb2", "00:08:a2:0c:bb:03", "172.16.20.1", 24, inbytes=567_890_123, outbytes=345_678_901),
        ],
        "vlans": [
            {"if": "igb1", "tag": 10, "vlanif": "igb1.10", "pcp": 0, "descr": "Office LAN VLAN 10"},
            {"if": "igb2", "tag": 30, "vlanif": "igb2.30", "pcp": 0, "descr": "Office Wi-Fi VLAN 30"},
        ],
        "static_routes": [
            {"network": "192.168.50.0/24", "gateway": "WAN_DHCP", "descr": "Partner network", "disabled": False},
            {"network": "10.10.0.0/16", "gateway": "WAN_DHCP", "descr": "HQ networks", "disabled": False},
        ],
        "gateways": [
            {"name": "WAN_DHCP", "srcip": "198.51.100.10", "monitorip": "198.51.100.1", "delay": 14.6, "stddev": 2.4, "loss": 0.0, "status": "online", "substatus": "none"},
        ],
        "services": [
            {"name": "dhcpd", "action": "dhcpd", "description": "DHCP Server", "enabled": True, "status": True},
            {"name": "unbound", "action": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
            {"name": "openvpn", "action": "openvpn", "description": "OpenVPN", "enabled": False, "status": False},
            {"name": "wireguard", "action": "wireguard", "description": "WireGuard", "enabled": True, "status": True},
            {"name": "ntpd", "action": "ntpd", "description": "NTP Daemon", "enabled": True, "status": True},
        ],
        "carp": {"enable": False, "maintenance_mode": False},
        "aliases": [
            _alias(0, "OFFICE_NETS", "network", "Office subnets", ["192.168.10.0/24", "172.16.20.0/24"], ["LAN", "Wi-Fi"]),
            _alias(1, "NTP_SERVERS", "host", "NTP servers", ["192.168.10.5"], ["Local NTP"]),
        ],
        "rules": [
            _rule(interface=["lan"], source="lan", destination="any", descr="Default allow LAN to any rule", tracker=2001),
            _rule(interface=["opt1"], source="opt1", destination="any", descr="Allow Wi-Fi to any", tracker=2002),
            _rule(interface=["wan"], protocol="udp", source="any", destination="198.51.100.10", destination_port="51820", descr="WireGuard tunnel to HQ", log=True, tracker=2003),
            _rule(type_="block", interface=["wan"], protocol="tcp", source="any", destination="192.168.10.20", destination_port="23", descr="Block Telnet to lab switch", log=True, tracker=2004),
        ],
        "ipsec": [],
        "ovpn_servers": [],
        "ovpn_clients": [
            {
                "name": "VPN Client (DC1)",
                "port": "1194",
                "vpnid": 2,
                "mgmt": "127.0.0.1:7506",
                "status": "connected",
                "state": "CONNECTED",
                "state_detail": "SUCCESS",
                "connect_time": "2026-12-14 08:15:00",
                "virtual_addr": "10.8.0.2",
                "virtual_addr6": "",
                "remote_host": "203.0.113.2",
                "remote_port": "1194",
                "local_host": "10.8.0.2",
                "local_port": "1195",
            }
        ],
        "wg_peers": peers,
        "wg_tunnels": [
            {
                "name": "wg0",
                "status": "up",
                "public_key": "OFFICEPUBKEY000000000000000000000000000000000=",
                "listen_port": "51820",
                "mtu": 1420,
                "transfer_rx": 8_421_337,
                "transfer_tx": 19_283_746,
                "inpkts": 21_000,
                "outpkts": 38_000,
                "descr": "WireGuard to HQ",
                "peers": peers,
            }
        ],
        "installed": {
            "pfSense-pkg-RESTAPI": "2.7.1",
            "pfSense-pkg-Suricata": "7.0.5",
            "pfSense-pkg-WireGuard": "1.0.9",
        },
        "package_configs": {},
        "url_aliases": [
            {
                "name": "OFFICE_DYNAMIC_PORTS",
                "type": "urltable_ports",
                "descr": "Office dynamic ports",
                "url": "https://example.com/pfleet/ports.txt",
                "updatefreq": "1",
            }
        ],
        "firewall_logs": [],
        "log_seq": 0,
        "auth_logs": [],
        "auth_seq": 0,
        "log_settings": {
            "enableremotelogging": False,
            "ipprotocol": "ipv4",
            "sourceip": "",
            "remoteserver": "",
            "remoteserver2": "",
            "remoteserver3": "",
            "logall": False,
            "filter": True,
            "dhcp": True,
            "auth": True,
            "portalauth": False,
            "vpn": True,
            "dpinger": True,
            "hostapd": False,
            "system": True,
            "resolver": True,
            "ppp": False,
            "routing": False,
            "ntpd": True,
            "logconfigchanges": True,
        },
        "port_forwards": [
            {
                "interface": "wan",
                "ipprotocol": "inet",
                "protocol": "tcp",
                "source": "any",
                "source_port": None,
                "destination": "wanip",
                "destination_port": "8080",
                "target": "192.168.10.30",
                "local_port": "80",
                "disabled": False,
                "nordr": False,
                "nosync": False,
                "descr": "Lab web UI",
                "natreflection": None,
                "associated_rule_id": "",
                "created_time": 1700000003,
                "created_by": "admin@10.10.0.5",
                "updated_time": 1700000003,
                "updated_by": "admin@10.10.0.5",
            }
        ],
        "applied": True,
    }


def _seed_bare() -> dict[str, Any]:
    """A minimal, freshly-installed pfSense used by the provisioning wizard demo."""
    state = _seed_core()
    state.update(
        {
            "hostname": "pfsense",
            "domain": "home.arpa",
            "serial": "MOCK-BARE-0001",
            "version": {
                "version": "2.7.2-RELEASE",
                "base": "2.7.2",
                "patch": "0",
                "buildtime": "2023-12-01 22:02:00",
            },
            "interfaces": [
                _iface("wan", "WAN", "igb0", "00:08:a2:0c:bb:01", "192.0.2.10", 24, "192.0.2.1"),
                _iface("lan", "LAN", "igb1", "00:08:a2:0c:bb:02", "192.168.1.1", 24),
                _iface("opt1", "", "igb2", "00:08:a2:0c:bb:03", "", 24),
                _iface("opt2", "", "igb3", "00:08:a2:0c:bb:04", "", 24),
            ],
            "vlans": [],
            "static_routes": [],
            "gateways": [],
            "services": [
                {"name": "dhcpd", "action": "dhcpd", "description": "DHCP Server", "enabled": True, "status": True},
                {"name": "sshd", "action": "sshd", "description": "Secure Shell Server", "enabled": True, "status": True},
            ],
            "carp": {},
            "ipsec": [],
            "ovpn_servers": [],
            "ovpn_clients": [],
            "wg_tunnels": [],
            "wg_peers": [],
            "rules": [
                _rule(
                    interface=["lan"],
                    source="lan",
                    destination="any",
                    descr="Default allow LAN to any rule",
                    tracker=1700000100,
                )
            ],
            "aliases": [],
            "url_aliases": [],
            "port_forwards": [],
            "installed": {},
            "package_configs": {},
            "firewall_logs": [],
            "auth_logs": [],
            "users": {
                "admin": {
                    "password": "pfsense",
                    "descr": "Administrator",
                    "priv": ["WebCfg - All pages"],
                }
            },
            "restapi_settings": {
                "enabled": True,
                "keep_backup": True,
                "login_protection": True,
                "auth_methods": ["key"],
                "jwt_exp": 3600,
            },
            "system_dns": {
                "dnsallowoverride": True,
                "dnslocalhost": None,
                "dnsserver": [],
            },
            "dns_resolver": {
                "enable": True,
                "port": "53",
                "dnssec": True,
                "forwarding": False,
                "regdhcp": True,
                "regdhcpstatic": True,
                "regovpnclients": True,
            },
            "pfrest_installed": False,
            "interface_configs": [
                {"id": 0, "if": "wan", "ifname": "igb0", "enable": True, "descr": "WAN", "typev4": "dhcp", "ipaddr": "", "subnet": "24", "gateway": ""},
                {"id": 1, "if": "lan", "ifname": "igb1", "enable": True, "descr": "LAN", "typev4": "static", "ipaddr": "192.168.1.1", "subnet": "24", "gateway": ""},
                {"id": 2, "if": "opt1", "ifname": "igb2", "enable": False, "descr": "", "typev4": "none", "ipaddr": "", "subnet": "", "gateway": ""},
                {"id": 3, "if": "opt2", "ifname": "igb3", "enable": False, "descr": "", "typev4": "none", "ipaddr": "", "subnet": "", "gateway": ""},
            ],
            "dhcp_servers": [
                {
                    "id": 0,
                    "interface": "lan",
                    "enable": True,
                    "range_from": "192.168.1.100",
                    "range_to": "192.168.1.200",
                    "gateway": "192.168.1.1",
                    "domain": "home.arpa",
                    "defaultleasetime": 86400,
                    "maxleasetime": 86400,
                    "dnsserver": [],
                }
            ],
            "interfaces_applied": True,
            "dhcp_applied": True,
            "applied": True,
        }
    )
    return state


def build_initial_states() -> dict[str, dict[str, Any]]:
    return {
        "mock-core-key": _seed_core(),
        "mock-edge-key": _seed_edge(),
        "mock-bare-key": _seed_bare(),
    }


STATES: dict[str, dict[str, Any]] = build_initial_states()


def reset_mock_state() -> None:
    STATES.clear()
    STATES.update(build_initial_states())


def _append_firewall_log(state: dict[str, Any], rule: dict[str, Any]) -> None:
    state["log_seq"] = int(state.get("log_seq", 0)) + 1
    seq = state["log_seq"]
    iface = (rule.get("interface") or ["wan"])[0]
    action = rule.get("type", "pass")
    proto = rule.get("protocol", "tcp")
    if proto in ("any", "tcp/udp"):
        proto = "tcp"
    if proto == "icmp":
        sport = dport = ""
        length = 84
    else:
        sport = str(random.randint(1024, 65000))
        port = str(rule.get("destination_port") or "443")
        dport = port if port.isdigit() else "443"
        length = random.randint(60, 1500)
    src = "10.10.0.25"
    dst = "203.0.113.10"
    ts = time.strftime("%b %d %H:%M:%S")
    csv = (
        f"1,0,,{int(rule.get('tracker') or 0)},{iface},match,{action},in,4,0x0,,64,"
        f"{seq},0,DF,6,{proto},{length},{src},{dst},{sport},{dport},0,S,1,1,1,1"
    )
    line = f"{ts} {state.get('hostname', 'fw')} filterlog[{10000 + seq % 1000}]: {csv}"
    logs = state.setdefault("firewall_logs", [])
    logs.append(line)
    if len(logs) > 1000:
        del logs[: len(logs) - 1000]


def _append_auth_log(state: dict[str, Any]) -> None:
    state["auth_seq"] = int(state.get("auth_seq", 0)) + 1
    seq = state["auth_seq"]
    host = state.get("hostname", "fw")
    ts = time.strftime("%b %d %H:%M:%S")
    port = 40000 + (seq * 137) % 20000
    templates = [
        (f"{host} sshd[{2000 + seq % 100}]: Accepted password for admin from 10.10.0.5 port {port} ssh2", "ssh"),
        (f"{host} sshd[{2000 + seq % 100}]: Failed password for admin from 203.0.113.{20 + seq % 200} port {port} ssh2", "ssh"),
        (f"{host} php-login[{3000 + seq % 100}]: Successful login for user 'admin' from: 10.10.0.5", "web"),
        (f"{host} sshd[{2000 + seq % 100}]: Invalid user root from 198.51.100.{30 + seq % 200} port {port}", "ssh"),
        (f"{host} php-login[{3000 + seq % 100}]: Failed login for user 'admin' from: 203.0.113.{40 + seq % 200}", "web"),
    ]
    message, _channel = templates[(seq - 1) % len(templates)]
    line = f"{ts} {message}"
    logs = state.setdefault("auth_logs", [])
    logs.append(line)
    if len(logs) > 500:
        del logs[: len(logs) - 500]


def _version_tuple(v: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in v.replace("-", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _build_config_xml(state: dict[str, Any]) -> str:
    from xml.sax.saxutils import escape

    def e(value: Any) -> str:
        return escape(str(value))

    lines: list[str] = [
        '<?xml version="1.0"?>',
        "<pfsense>",
        f"  <version>{e(state['version']['base'])}</version>",
        "  <system>",
        f"    <hostname>{e(state['hostname'])}</hostname>",
        f"    <domain>{e(state['domain'])}</domain>",
        "  </system>",
        "  <aliases>",
    ]
    for alias in state["aliases"]:
        lines += [
            "    <alias>",
            f"      <name>{e(alias.get('name', ''))}</name>",
            f"      <type>{e(alias.get('type', ''))}</type>",
            f"      <address>{e(' '.join(alias.get('address') or []))}</address>",
            f"      <descr>{e(alias.get('descr', ''))}</descr>",
            "    </alias>",
        ]
    for url_alias in state.get("url_aliases", []):
        lines += [
            "    <alias>",
            f"      <name>{e(url_alias.get('name', ''))}</name>",
            f"      <type>{e(url_alias.get('type', 'urltable'))}</type>",
            f"      <descr>{e(url_alias.get('descr', ''))}</descr>",
            f"      <url>{e(url_alias.get('url', ''))}</url>",
            f"      <updatefreq>{e(url_alias.get('updatefreq', '7'))}</updatefreq>",
            "    </alias>",
        ]
    lines += ["  </aliases>", "  <filter>"]
    for rule in state["rules"]:
        iface = " ".join(rule.get("interface") or [])
        lines += [
            "    <rule>",
            f"      <type>{e(rule.get('type', 'pass'))}</type>",
            f"      <interface>{e(iface)}</interface>",
            f"      <ipprotocol>{e(rule.get('ipprotocol', 'inet'))}</ipprotocol>",
            f"      <protocol>{e(rule.get('protocol', 'any'))}</protocol>",
            f"      <source>{e(rule.get('source', 'any'))}</source>",
        ]
        if rule.get("source_port"):
            lines.append(f"      <sourceport>{e(rule['source_port'])}</sourceport>")
        lines.append(f"      <destination>{e(rule.get('destination', 'any'))}</destination>")
        if rule.get("destination_port"):
            lines.append(f"      <destinationport>{e(rule['destination_port'])}</destinationport>")
        lines += [
            f"      <descr>{e(rule.get('descr', ''))}</descr>",
            f"      <tracker>{e(rule.get('tracker', 0))}</tracker>",
        ]
        if rule.get("disabled"):
            lines.append("      <disabled/>")
        if rule.get("log"):
            lines.append("      <log/>")
        lines.append("    </rule>")
    lines.append("  </filter>")
    lines.append("  <nat>")
    for pf in state.get("port_forwards", []):
        lines += [
            "    <rule>",
            f"      <interface>{e(pf.get('interface', ''))}</interface>",
            f"      <ipprotocol>{e(pf.get('ipprotocol', 'inet'))}</ipprotocol>",
            f"      <protocol>{e(pf.get('protocol', 'tcp'))}</protocol>",
            f"      <source>{e(pf.get('source', 'any'))}</source>",
        ]
        if pf.get("source_port"):
            lines.append(f"      <sourceport>{e(pf['source_port'])}</sourceport>")
        lines.append(f"      <destination>{e(pf.get('destination', 'wanip'))}</destination>")
        if pf.get("destination_port"):
            lines.append(f"      <destinationport>{e(pf['destination_port'])}</destinationport>")
        lines += [
            f"      <target>{e(pf.get('target', ''))}</target>",
            f"      <local-port>{e(pf.get('local_port', ''))}</local-port>",
            f"      <descr>{e(pf.get('descr', ''))}</descr>",
        ]
        if pf.get("disabled"):
            lines.append("      <disabled/>")
        lines.append("    </rule>")
    lines += ["  </nat>", "</pfsense>", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- app

app = FastAPI(title="Mock pfSense REST API", version="2.7.2-mock")


@app.exception_handler(HTTPException)
async def http_exc_handler(request: Request, exc: HTTPException) -> JSONResponse:
    status_names = {400: "bad request", 401: "unauthorized", 403: "forbidden", 404: "not found", 405: "method not allowed", 422: "unprocessable entity", 500: "internal server error"}
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "code": exc.status_code,
            "status": status_names.get(exc.status_code, "error"),
            "response_id": "ERROR",
            "message": str(exc.detail),
            "data": [],
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exc_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "code": 422,
            "status": "unprocessable entity",
            "response_id": "VALIDATION_FAILED",
            "message": "Validation error",
            "data": [],
        },
    )


def get_state(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Authentication failed: missing X-API-Key")
    state = STATES.get(x_api_key)
    if state is None:
        raise HTTPException(status_code=401, detail="Authentication failed: invalid API key")
    return state


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "nodes": str(len(STATES))}


@app.get("/api/v2/status/system")
async def status_system(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    cpu = state["cpu_base"] + state["cpu_amp"] * math.sin(time.time() / 45.0)
    return _ok(
        {
            "platform": state["platform"],
            "serial": state["serial"],
            "netgate_id": "",
            "uptime": state["uptime"],
            "bios_vendor": "Mock BIOS Vendor",
            "bios_version": "1.0",
            "bios_date": "01/01/2024",
            "kernel_pti": True,
            "mds_mitigation": "Mitigated",
            "temp_c": state["temp_c"],
            "temp_f": round(state["temp_c"] * 9 / 5 + 32, 1),
            "cpu_model": state["cpu_model"],
            "cpu_load_avg": state["cpu_load_avg"],
            "cpu_count": state["cpu_count"],
            "cpu_usage": round(max(cpu, 0.0), 1),
            "mbuf_usage": state["mbuf_usage"],
            "mem_usage": state["mem_usage"],
            "swap_usage": state["swap_usage"],
            "disk_usage": state["disk_usage"],
        }
    )


@app.get("/api/v2/system/version")
async def system_version(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok(state["version"])


@app.get("/api/v2/status/interfaces")
async def status_interfaces(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    data = []
    for idx, iface in enumerate(state["interfaces"]):
        item = {"id": idx, **iface}
        data.append(item)
    return _ok(data)


@app.get("/api/v2/status/gateways")
async def status_gateways(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **gw} for i, gw in enumerate(state["gateways"])])


@app.get("/api/v2/status/services")
async def status_services(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **svc} for i, svc in enumerate(state["services"])])


@app.get("/api/v2/status/carp")
async def status_carp(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok(state["carp"])


@app.get("/api/v2/interface/vlans")
async def list_vlans(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **v} for i, v in enumerate(state.get("vlans", []))])


@app.get("/api/v2/routing/static_routes")
async def list_static_routes(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **r} for i, r in enumerate(state.get("static_routes", []))])


@app.get("/api/v2/status/ipsec/sas")
async def status_ipsec_sas(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **sa} for i, sa in enumerate(state["ipsec"])])


@app.get("/api/v2/status/openvpn/servers")
async def status_ovpn_servers(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **s} for i, s in enumerate(state["ovpn_servers"])])


@app.get("/api/v2/status/openvpn/clients")
async def status_ovpn_clients(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **c} for i, c in enumerate(state["ovpn_clients"])])


@app.get("/api/v2/status/wireguard/tunnels")
async def status_wg_tunnels(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **t} for i, t in enumerate(state["wg_tunnels"])])


@app.get("/api/v2/status/wireguard/peers")
async def status_wg_peers(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **p} for i, p in enumerate(state["wg_peers"])])


# --------------------------------------------------------------------------- firewall rules

RULE_READ_ONLY = {"id", "tracker", "created_time", "created_by", "updated_time", "updated_by", "associated_rule_id"}


def _rule_out(idx: int, rule: dict[str, Any]) -> dict[str, Any]:
    return {"id": idx, **copy.deepcopy(rule)}


@app.get("/api/v2/firewall/rules")
async def list_rules(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([_rule_out(i, r) for i, r in enumerate(state["rules"])])


async def _read_json(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except Exception:
        data = None
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    return data


@app.get("/api/v2/firewall/rule")
async def get_rule(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["rules"]):
        raise HTTPException(status_code=404, detail=f"Firewall rule {id} not found")
    return _ok(_rule_out(id, state["rules"][id]))


@app.post("/api/v2/firewall/rule")
async def create_rule(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    placement = body.pop("placement", None)
    for field in ("type", "interface", "ipprotocol", "source", "destination"):
        if field not in body or body[field] in (None, "", []):
            raise HTTPException(status_code=422, detail=f"Missing required field: {field}")
    if not isinstance(body["interface"], list):
        raise HTTPException(status_code=422, detail="Field 'interface' must be an array")
    rule = _rule(
        type_=str(body["type"]),
        interface=[str(i) for i in body["interface"]],
        ipprotocol=str(body["ipprotocol"]),
        protocol=str(body.get("protocol") or "any"),
        source=str(body["source"]),
        source_port=(str(body["source_port"]) if body.get("source_port") else None),
        destination=str(body["destination"]),
        destination_port=(str(body["destination_port"]) if body.get("destination_port") else None),
        descr=str(body.get("descr") or ""),
        disabled=bool(body.get("disabled", False)),
        log=bool(body.get("log", False)),
        tracker=int(body.get("tracker") or int(time.time())),
        floating=bool(body.get("floating", False)),
        direction=(str(body.get("direction")) if body.get("direction") else None),
    )
    for extra in ("statetype", "gateway", "sched", "dscp", "tag", "quick", "icmptype", "tcp_flags_any", "tcp_flags_set", "tcp_flags_out_of"):
        if extra in body:
            rule[extra] = body[extra]
    if placement is None:
        position = len(state["rules"])
    else:
        try:
            position = max(0, min(int(placement), len(state["rules"])))
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid placement")
    state["rules"].insert(position, rule)
    state["applied"] = False
    return _ok(_rule_out(position, rule))


@app.patch("/api/v2/firewall/rule")
async def patch_rule(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    if "id" not in body:
        raise HTTPException(status_code=422, detail="Missing required field: id")
    rule_id = int(body["id"])
    if rule_id < 0 or rule_id >= len(state["rules"]):
        raise HTTPException(status_code=404, detail=f"Firewall rule {rule_id} not found")
    rule = state["rules"][rule_id]
    placement = body.pop("placement", None)
    for key, value in body.items():
        if key in RULE_READ_ONLY:
            continue
        if key in ("interface",) and not isinstance(value, list):
            raise HTTPException(status_code=422, detail="Field 'interface' must be an array")
        rule[key] = value
    rule["updated_time"] = int(time.time())
    rule["updated_by"] = "admin@10.10.0.5"
    new_position = rule_id
    if placement is not None:
        try:
            new_position = max(0, min(int(placement), len(state["rules"]) - 1))
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid placement")
        if new_position != rule_id:
            state["rules"].pop(rule_id)
            state["rules"].insert(new_position, rule)
    state["applied"] = False
    return _ok(_rule_out(new_position, rule))


@app.delete("/api/v2/firewall/rule")
async def delete_rule(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["rules"]):
        raise HTTPException(status_code=404, detail=f"Firewall rule {id} not found")
    removed = state["rules"].pop(id)
    state["applied"] = False
    return _ok(_rule_out(id, removed))


@app.get("/api/v2/firewall/apply")
async def get_apply(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok({"applied": bool(state.get("applied", True)), "pending_subsystems": [] if state.get("applied", True) else ["filter"]})


@app.post("/api/v2/firewall/apply")
async def post_apply(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    state["applied"] = True
    return _ok({"applied": True, "pending_subsystems": []})


# --------------------------------------------------------------------------- firewall aliases


@app.get("/api/v2/firewall/aliases")
async def list_aliases(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **copy.deepcopy(a)} for i, a in enumerate(state["aliases"])])


@app.get("/api/v2/firewall/alias")
async def get_alias(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["aliases"]):
        raise HTTPException(status_code=404, detail=f"Alias {id} not found")
    return _ok({"id": id, **copy.deepcopy(state["aliases"][id])})


@app.post("/api/v2/firewall/alias")
async def create_alias(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    name = body.get("name")
    type_ = body.get("type")
    if not name or not type_:
        raise HTTPException(status_code=422, detail="Fields 'name' and 'type' are required")
    if type_ not in ("host", "network", "port"):
        raise HTTPException(status_code=422, detail="Invalid alias type")
    if any(a.get("name") == name for a in state["aliases"]):
        raise HTTPException(status_code=400, detail=f"Alias '{name}' already exists")
    address = body.get("address") or []
    if not isinstance(address, list):
        raise HTTPException(status_code=422, detail="Field 'address' must be an array")
    detail = body.get("detail") or []
    state["aliases"].append(
        {
            "name": str(name),
            "type": str(type_),
            "descr": str(body.get("descr") or ""),
            "address": [str(x) for x in address],
            "detail": [str(x) for x in detail][: len(address)],
        }
    )
    state["applied"] = False
    return _ok({"id": len(state["aliases"]) - 1, **copy.deepcopy(state["aliases"][-1])})


@app.patch("/api/v2/firewall/alias")
async def patch_alias(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    if "id" not in body:
        raise HTTPException(status_code=422, detail="Missing required field: id")
    alias_id = int(body["id"])
    if alias_id < 0 or alias_id >= len(state["aliases"]):
        raise HTTPException(status_code=404, detail=f"Alias {alias_id} not found")
    alias = state["aliases"][alias_id]
    for key in ("name", "type", "descr", "address", "detail"):
        if key in body:
            if key == "type" and body[key] not in ("host", "network", "port"):
                raise HTTPException(status_code=422, detail="Invalid alias type")
            if key in ("address", "detail") and not isinstance(body[key], list):
                raise HTTPException(status_code=422, detail=f"Field '{key}' must be an array")
            alias[key] = body[key]
    state["applied"] = False
    return _ok({"id": alias_id, **copy.deepcopy(alias)})


@app.delete("/api/v2/firewall/alias")
async def delete_alias(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["aliases"]):
        raise HTTPException(status_code=404, detail=f"Alias {id} not found")
    removed = state["aliases"].pop(id)
    state["applied"] = False
    return _ok({"id": id, **copy.deepcopy(removed)})


# --------------------------------------------------------------------------- NAT port forwarding

PF_READ_ONLY = {"id", "created_time", "created_by", "updated_time", "updated_by"}


def _pf_out(idx: int, pf: dict[str, Any]) -> dict[str, Any]:
    return {"id": idx, **copy.deepcopy(pf)}


@app.get("/api/v2/firewall/nat/port_forwards")
async def list_port_forwards(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([_pf_out(i, p) for i, p in enumerate(state["port_forwards"])])


@app.get("/api/v2/firewall/nat/port_forward")
async def get_port_forward(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["port_forwards"]):
        raise HTTPException(status_code=404, detail=f"Port forward {id} not found")
    return _ok(_pf_out(id, state["port_forwards"][id]))


@app.post("/api/v2/firewall/nat/port_forward")
async def create_port_forward(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    for field in ("interface", "protocol", "source", "destination", "target", "local_port"):
        if field not in body or body[field] in (None, ""):
            raise HTTPException(status_code=422, detail=f"Missing required field: {field}")
    if body["protocol"] not in ("tcp", "udp", "tcp/udp"):
        raise HTTPException(status_code=422, detail="Invalid protocol")
    pf = {
        "interface": str(body["interface"]),
        "ipprotocol": str(body.get("ipprotocol") or "inet"),
        "protocol": str(body["protocol"]),
        "source": str(body["source"]),
        "source_port": (str(body["source_port"]) if body.get("source_port") else None),
        "destination": str(body["destination"]),
        "destination_port": (str(body["destination_port"]) if body.get("destination_port") else None),
        "target": str(body["target"]),
        "local_port": str(body["local_port"]),
        "disabled": bool(body.get("disabled", False)),
        "nordr": bool(body.get("nordr", False)),
        "nosync": bool(body.get("nosync", False)),
        "descr": str(body.get("descr") or ""),
        "natreflection": body.get("natreflection"),
        "associated_rule_id": str(body.get("associated_rule_id") or ""),
        "created_time": int(time.time()),
        "created_by": "admin@10.10.0.5",
        "updated_time": int(time.time()),
        "updated_by": "admin@10.10.0.5",
    }
    state["port_forwards"].append(pf)
    state["applied"] = False
    return _ok(_pf_out(len(state["port_forwards"]) - 1, pf))


@app.patch("/api/v2/firewall/nat/port_forward")
async def patch_port_forward(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    if "id" not in body:
        raise HTTPException(status_code=422, detail="Missing required field: id")
    pf_id = int(body["id"])
    if pf_id < 0 or pf_id >= len(state["port_forwards"]):
        raise HTTPException(status_code=404, detail=f"Port forward {pf_id} not found")
    pf = state["port_forwards"][pf_id]
    for key, value in body.items():
        if key in PF_READ_ONLY:
            continue
        if key == "protocol" and value not in ("tcp", "udp", "tcp/udp"):
            raise HTTPException(status_code=422, detail="Invalid protocol")
        if key in ("source_port", "destination_port") and value == "":
            value = None
        pf[key] = value
    pf["updated_time"] = int(time.time())
    pf["updated_by"] = "admin@10.10.0.5"
    state["applied"] = False
    return _ok(_pf_out(pf_id, pf))


@app.delete("/api/v2/firewall/nat/port_forward")
async def delete_port_forward(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    if id < 0 or id >= len(state["port_forwards"]):
        raise HTTPException(status_code=404, detail=f"Port forward {id} not found")
    removed = state["port_forwards"].pop(id)
    state["applied"] = False
    return _ok(_pf_out(id, removed))


# --------------------------------------------------------------------------- packages / updates


def _installed_packages(state: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for name, installed_version in state["installed"].items():
        info = PACKAGE_CATALOG.get(name)
        if not info:
            continue
        latest = info["version"]
        result.append(
            {
                "name": name,
                "shortname": info["shortname"],
                "descr": info["descr"],
                "installed_version": installed_version,
                "latest_version": latest,
                "update_available": _version_tuple(installed_version) < _version_tuple(latest),
            }
        )
    return result


@app.get("/api/v2/system/packages")
async def list_packages(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **p} for i, p in enumerate(_installed_packages(state))])


@app.get("/api/v2/system/package")
async def get_package(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    pkgs = _installed_packages(state)
    if id < 0 or id >= len(pkgs):
        raise HTTPException(status_code=404, detail=f"Package {id} not found")
    return _ok({"id": id, **pkgs[id]})


@app.post("/api/v2/system/package")
async def install_package(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    name = body.get("name")
    if not name:
        raise HTTPException(status_code=422, detail="Field 'name' is required")
    info = PACKAGE_CATALOG.get(str(name))
    if info is None:
        raise HTTPException(status_code=404, detail=f"Package '{name}' not found in repository")
    state["installed"][str(name)] = info["version"]
    pkgs = _installed_packages(state)
    idx = next(i for i, p in enumerate(pkgs) if p["name"] == name)
    return _ok({"id": idx, **pkgs[idx]})


@app.delete("/api/v2/system/package")
async def delete_package(id: int = Query(...), state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    pkgs = _installed_packages(state)
    if id < 0 or id >= len(pkgs):
        raise HTTPException(status_code=404, detail=f"Package {id} not found")
    removed = pkgs[id]
    state["installed"].pop(removed["name"], None)
    return _ok({"id": id, **removed})


@app.get("/api/v2/system/package/available")
async def list_available_packages(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    result = []
    for idx, (name, info) in enumerate(PACKAGE_CATALOG.items()):
        result.append(
            {
                "id": idx,
                "name": name,
                "shortname": info["shortname"],
                "descr": info["descr"],
                "version": info["version"],
                "installed": name in state["installed"],
                "deps": info.get("deps", []),
            }
        )
    return _ok(result)


@app.post("/api/v2/system/update")
async def system_update(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    # Simulate upgrading all installed packages to the latest catalog versions.
    for name in list(state["installed"].keys()):
        info = PACKAGE_CATALOG.get(name)
        if info:
            state["installed"][name] = info["version"]
    state["version"] = {
        **state["version"],
        "version": "2.7.2-RELEASE" if state["version"]["base"] < "2.7.2" else state["version"]["version"],
        "base": "2.7.2" if state["version"]["base"] < "2.7.2" else state["version"]["base"],
    }
    return _ok({})


# --------------------------------------------------------------------------- diagnostics


@app.get("/api/v2/status/logs/firewall")
async def firewall_logs(limit: int = 500, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    logs: list[str] = state.setdefault("firewall_logs", [])
    if not logs:
        for rule in state.get("rules", []):
            if rule.get("log") and not rule.get("disabled"):
                _append_firewall_log(state, rule)
                _append_firewall_log(state, rule)
    candidates = [r for r in state.get("rules", []) if r.get("log") and not r.get("disabled")]
    if candidates:
        for rule in candidates[:10]:
            _append_firewall_log(state, rule)
    latest = logs[-limit:] if limit and limit > 0 else logs
    return _ok([{"text": line} for line in latest])


@app.get("/api/v2/status/logs/auth")
async def auth_logs(limit: int = 500, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    logs: list[str] = state.setdefault("auth_logs", [])
    if not logs:
        for _ in range(3):
            _append_auth_log(state)
    _append_auth_log(state)
    latest = logs[-limit:] if limit and limit > 0 else logs
    return _ok([{"text": line} for line in latest])


@app.get("/api/v2/status/logs/settings")
async def get_log_settings(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok(state.setdefault("log_settings", {}))


@app.patch("/api/v2/status/logs/settings")
async def patch_log_settings(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    dry_run = bool(body.pop("dry_run", False))
    settings = state.setdefault("log_settings", {})
    if not dry_run:
        for key, value in body.items():
            if key in (
                "enableremotelogging", "ipprotocol", "sourceip", "remoteserver",
                "remoteserver2", "remoteserver3", "logall", "filter", "dhcp",
                "auth", "portalauth", "vpn", "dpinger", "hostapd", "system",
                "resolver", "ppp", "routing", "ntpd", "logconfigchanges",
            ):
                settings[key] = value
    return _ok(settings)


@app.post("/api/v2/diagnostics/command_prompt")
async def command_prompt(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request)
    command = str(body.get("command") or "").strip()
    url_prefix = "PFLEET_URL_ALIAS="
    if command.startswith(url_prefix):
        token = command[len(url_prefix):].split(" ", 1)[0]
        try:
            payload = json.loads(base64.b64decode(token).decode("utf-8"))
        except Exception:
            return _ok({"command": command, "output": "invalid payload", "result_code": 1})
        aliases = state.setdefault("url_aliases", [])
        if payload.get("o") == "d":
            name = str(payload.get("n") or "")
            state["url_aliases"] = [
                a for a in aliases if str(a.get("name")) != name
            ]
        else:
            new_name = str(payload.get("n") or "")
            old_name = str(payload.get("old") or "")
            entry = {
                "name": new_name,
                "type": str(payload.get("t") or "urltable"),
                "descr": str(payload.get("d") or ""),
                "url": str(payload.get("u") or ""),
                "updatefreq": str(payload.get("f") or "7"),
            }
            replaced = False
            for idx, item in enumerate(aliases):
                if str(item.get("name")) in (new_name, old_name) and old_name:
                    aliases[idx] = entry
                    replaced = True
                    break
                if str(item.get("name")) == new_name:
                    aliases[idx] = entry
                    replaced = True
                    break
            if not replaced:
                aliases.append(entry)
        return _ok(
            {
                "command": command,
                "output": "mock: URL alias updated",
                "result_code": 0,
            }
        )
    prefix = "PFLEET_PACKAGE_CONFIG="
    if command.startswith(prefix):
        token = command[len(prefix):].split(" ", 1)[0]
        try:
            payload = json.loads(base64.b64decode(token).decode("utf-8"))
        except Exception:
            return _ok({"command": command, "output": "invalid payload", "result_code": 1})
        configs = state.setdefault("package_configs", {})
        pkg_key = str(payload.get("p") or "")
        values = payload.get("v")
        if not pkg_key or not isinstance(values, dict):
            return _ok({"command": command, "output": "invalid payload", "result_code": 1})
        current = configs.get(pkg_key, {})
        current.update(values)
        configs[pkg_key] = current
        return _ok(
            {
                "command": command,
                "output": f"mock: stored package config for {pkg_key}",
                "result_code": 0,
            }
        )
    if command not in ALLOWED_COMMANDS:
        return _ok({"command": command, "output": f"mock: command not allowed: {command}", "result_code": 1})
    if not state.get("installed") or "pfSense-pkg-RESTAPI" not in state.get("installed", {}):
        pass
    return _ok(
        {
            "command": command,
            "output": _build_config_xml(state),
            "result_code": 0,
        }
    )


# --------------------------------------------------------------------------- provisioning wizard mock API


def _ensure_prov_fields(state: dict[str, Any]) -> None:
    state.setdefault(
        "users",
        {"admin": {"password": "pfsense", "descr": "Administrator", "priv": ["WebCfg - All pages"]}},
    )
    state.setdefault(
        "restapi_settings",
        {"enabled": True, "keep_backup": True, "login_protection": True, "auth_methods": ["key"]},
    )
    if "interface_configs" not in state:
        configs = []
        for idx, iface in enumerate(state.get("interfaces", [])):
            configs.append(
                {
                    "id": idx,
                    "if": iface.get("name", f"opt{idx}"),
                    "ifname": iface.get("hwif", ""),
                    "enable": bool(iface.get("enable", True)),
                    "descr": iface.get("descr", ""),
                    "typev4": "static",
                    "ipaddr": iface.get("ipaddr", ""),
                    "subnet": iface.get("subnet", "24"),
                    "gateway": iface.get("gateway", ""),
                }
            )
        state["interface_configs"] = configs
    state.setdefault("pfrest_installed", True)
    state.setdefault("users_applied", True)


def _state_from_basic(request: Request) -> dict[str, Any]:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        raise HTTPException(status_code=401, detail="Basic authentication required")
    try:
        decoded = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid basic credentials")
    seen: set[int] = set()
    for state in list(STATES.values()):
        if id(state) in seen:
            continue
        seen.add(id(state))
        # Only states that explicitly carry provisionable users participate in
        # Basic auth. The seeded demo nodes (core/edge) are API-key only and must
        # not accept the bootstrap admin/pfsense credentials.
        if "users" not in state:
            continue
        user = state.get("users", {}).get(username)
        if user and str(user.get("password")) == password and not user.get("disabled"):
            return state
    raise HTTPException(status_code=401, detail="Authentication failed")


@app.post("/api/v2/auth/jwt")
async def auth_jwt(request: Request) -> JSONResponse:
    _state_from_basic(request)
    return _ok({"token": "mock-jwt-token"})


@app.post("/api/v2/auth/key")
async def auth_create_key(request: Request) -> JSONResponse:
    state = _state_from_basic(request)
    body = await _read_json(request) or {}
    username = str(body.get("username") or "admin")
    if username not in state.get("users", {}):
        raise HTTPException(status_code=404, detail=f"User {username} not found")
    key = "mock-key-" + secrets.token_hex(12)
    STATES[key] = state
    state.setdefault("api_keys", {})[key] = {
        "username": username,
        "descr": body.get("descr", ""),
    }
    return _ok({"key": key, "username": username, "descr": body.get("descr", "")})


@app.get("/api/v2/users")
async def list_users(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    data = []
    for idx, (name, info) in enumerate(state["users"].items()):
        data.append(
            {
                "id": idx,
                "name": name,
                "descr": info.get("descr", ""),
                "disabled": bool(info.get("disabled", False)),
                "scope": info.get("scope", "user"),
                "priv": list(info.get("priv", [])),
            }
        )
    return _ok(data)


@app.patch("/api/v2/user")
async def patch_user(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    names = list(state["users"].keys())
    try:
        uid = int(body.get("id"))
        name = names[uid]
    except (TypeError, ValueError, IndexError):
        raise HTTPException(status_code=404, detail="User not found")
    info = state["users"][name]
    for field in ("password", "descr", "disabled", "priv"):
        if field in body and body[field] is not None:
            info[field] = body[field]
    return _ok({"id": uid, "name": name, "descr": info.get("descr", "")})


@app.post("/api/v2/user")
async def create_user(request: Request) -> JSONResponse:
    x_key = request.headers.get("x-api-key")
    if x_key:
        state = STATES.get(x_key)
        if state is None:
            raise HTTPException(status_code=401, detail="Authentication failed: invalid API key")
    else:
        state = _state_from_basic(request)
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    name = body.get("name")
    password = body.get("password")
    if not name or not password:
        raise HTTPException(status_code=422, detail="Fields 'name' and 'password' are required")
    if name in state["users"]:
        raise HTTPException(status_code=409, detail=f"User {name} already exists")
    state["users"][str(name)] = {
        "password": str(password),
        "descr": str(body.get("descr") or "Pfleet automation"),
        "priv": list(body.get("priv") or ["WebCfg - All pages"]),
    }
    idx = list(state["users"]).index(str(name))
    return _ok({"id": idx, "name": name})


@app.get("/api/v2/system/restapi/settings")
async def get_restapi_settings(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    return _ok(dict(state["restapi_settings"]))


@app.patch("/api/v2/system/restapi/settings")
async def patch_restapi_settings(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    for key, value in body.items():
        if key != "id":
            state["restapi_settings"][key] = value
    return _ok(dict(state["restapi_settings"]))


@app.get("/api/v2/interfaces")
async def list_interface_configs(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    return _ok([{"id": i, **copy.deepcopy(cfg)} for i, cfg in enumerate(state["interface_configs"])])


@app.patch("/api/v2/interface")
async def patch_interface_config(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    try:
        idx = int(body.get("id"))
        cfg = state["interface_configs"][idx]
    except (TypeError, ValueError, IndexError):
        raise HTTPException(status_code=404, detail="Interface not found")
    for key, value in body.items():
        if key != "id" and value is not None:
            cfg[key] = value
    # keep status interface in sync
    for status_iface in state.get("interfaces", []):
        if status_iface.get("name") == cfg.get("if"):
            status_iface["ipaddr"] = cfg.get("ipaddr", "")
            status_iface["subnet"] = cfg.get("subnet", "")
            status_iface["gateway"] = cfg.get("gateway", "")
            status_iface["descr"] = cfg.get("descr", "")
            status_iface["enable"] = bool(cfg.get("enable", True))
            status_iface["status"] = "up" if cfg.get("enable") else "down"
    state["interfaces_applied"] = False
    return _ok({"id": idx, **copy.deepcopy(cfg)})


@app.post("/api/v2/interface/apply")
async def apply_interfaces(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    state["interfaces_applied"] = True
    return _ok({"applied": True, "pending_interfaces": []})


@app.post("/api/v2/interface/vlan")
async def create_vlan(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    parent = str(body.get("if") or "").strip()
    try:
        tag = int(body.get("tag"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Field 'tag' must be an integer")
    if not parent or not 1 <= tag <= 4094:
        raise HTTPException(status_code=422, detail="Invalid parent interface or VLAN tag")
    parent_cfg = next(
        (c for c in state["interface_configs"] if c.get("ifname") == parent or c.get("if") == parent),
        None,
    )
    if parent_cfg is None:
        raise HTTPException(status_code=404, detail=f"Parent interface {parent} not found")
    vlanif = f"{parent_cfg.get('ifname')}.{tag}"
    if any(v.get("vlanif") == vlanif or (v.get("if") == parent_cfg.get("ifname") and int(v.get("tag", 0)) == tag) for v in state["vlans"]):
        raise HTTPException(status_code=409, detail=f"VLAN {tag} already exists on {parent}")
    entry = {
        "if": parent_cfg.get("ifname"),
        "tag": tag,
        "vlanif": vlanif,
        "pcp": int(body.get("pcp") or 0),
        "descr": str(body.get("descr") or ""),
    }
    state["vlans"].append(entry)
    # Simulate automatic interface assignment (optN) so IP config can be applied.
    existing_names = {c.get("if") for c in state["interface_configs"]}
    new_name = next(f"opt{n}" for n in range(1, 100) if f"opt{n}" not in existing_names)
    cfg = {
        "id": len(state["interface_configs"]),
        "if": new_name,
        "ifname": vlanif,
        "enable": True,
        "descr": entry["descr"] or f"VLAN {tag}",
        "typev4": "none",
        "ipaddr": "",
        "subnet": "",
        "gateway": "",
    }
    state["interface_configs"].append(cfg)
    state["interfaces"].append(
        _iface(new_name, cfg["descr"], vlanif, "00:08:a2:0c:cc:%02x" % (tag % 255), "", 24)
    )
    return _ok({"id": len(state["vlans"]) - 1, **entry, "assigned_if": new_name})


@app.get("/api/v2/services/dhcp_server")
async def list_dhcp_servers(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok([{"id": i, **copy.deepcopy(s)} for i, s in enumerate(state.get("dhcp_servers", []))])


@app.patch("/api/v2/services/dhcp_server")
async def patch_dhcp_server(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request) or {}
    servers = state.setdefault("dhcp_servers", [])
    try:
        idx = int(body.get("id"))
        server = servers[idx]
    except (TypeError, ValueError, IndexError):
        raise HTTPException(status_code=404, detail="DHCP server not found")
    for key, value in body.items():
        if key != "id" and value is not None:
            server[key] = value
    state["dhcp_applied"] = False
    return _ok({"id": idx, **copy.deepcopy(server)})


@app.post("/api/v2/services/dhcp_server")
async def create_dhcp_server(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request) or {}
    interface = str(body.get("interface") or "")
    if not interface:
        raise HTTPException(status_code=422, detail="Field 'interface' is required")
    servers = state.setdefault("dhcp_servers", [])
    if any(s.get("interface") == interface for s in servers):
        raise HTTPException(status_code=409, detail=f"DHCP server on {interface} already exists")
    entry = {
        "interface": interface,
        "enable": bool(body.get("enable", True)),
        "range_from": body.get("range_from", ""),
        "range_to": body.get("range_to", ""),
        "gateway": body.get("gateway", ""),
        "domain": body.get("domain", ""),
        "defaultleasetime": body.get("defaultleasetime", 86400),
        "maxleasetime": body.get("maxleasetime", 86400),
        "dnsserver": list(body.get("dnsserver") or []),
    }
    servers.append(entry)
    state["dhcp_applied"] = False
    return _ok({"id": len(servers) - 1, **entry})


@app.post("/api/v2/services/dhcp_server/apply")
async def apply_dhcp_server(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    state["dhcp_applied"] = True
    return _ok({"applied": True})


@app.patch("/api/v2/system/hostname")
async def patch_system_hostname(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request) or {}
    if body.get("hostname"):
        state["hostname"] = str(body["hostname"])
    if body.get("domain") is not None:
        state["domain"] = str(body["domain"])
    return _ok({"hostname": state["hostname"], "domain": state["domain"]})


@app.get("/api/v2/system/hostname")
async def get_system_hostname(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok({"hostname": state.get("hostname", ""), "domain": state.get("domain", "")})


@app.get("/api/v2/system/dns")
async def get_system_dns(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    dns = state.setdefault("system_dns", {"dnsallowoverride": True, "dnslocalhost": None, "dnsserver": []})
    return _ok(copy.deepcopy(dns))


@app.patch("/api/v2/system/dns")
async def patch_system_dns(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    dns = state.setdefault("system_dns", {"dnsallowoverride": True, "dnslocalhost": None, "dnsserver": []})
    for key in ("dnsallowoverride", "dnslocalhost", "dnsserver"):
        if key in body:
            dns[key] = body[key]
    return _ok(copy.deepcopy(dns))


@app.get("/api/v2/services/dns_resolver/settings")
async def get_dns_resolver_settings(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    resolver = state.setdefault(
        "dns_resolver",
        {"enable": True, "port": "53", "dnssec": True, "forwarding": False},
    )
    return _ok(copy.deepcopy(resolver))


@app.patch("/api/v2/services/dns_resolver/settings")
async def patch_dns_resolver_settings(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    body = await _read_json(request) or {}
    resolver = state.setdefault(
        "dns_resolver",
        {"enable": True, "port": "53", "dnssec": True, "forwarding": False},
    )
    for key, value in body.items():
        if key != "id" and value is not None:
            resolver[key] = value
    return _ok(copy.deepcopy(resolver))


@app.post("/api/v2/services/dns_resolver/apply")
async def apply_dns_resolver(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok({"applied": True})


@app.post("/api/v2/mock/install_pfrest")
async def mock_install_pfrest(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    _ensure_prov_fields(state)
    state["pfrest_installed"] = True
    state["installed"]["pfSense-pkg-RESTAPI"] = "2.7.2"
    return _ok({"installed": "pfSense-pkg-RESTAPI", "version": "2.7.2", "reboot_required": False})


@app.post("/api/v2/mock/reset_bare")
async def mock_reset_bare(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    fresh = _seed_bare()
    state.clear()
    state.update(fresh)
    return _ok({"reset": True})


@app.get("/api/v2/mock/snapshot")
async def mock_snapshot(state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    return _ok(copy.deepcopy(state))


@app.post("/api/v2/mock/restore")
async def mock_restore(request: Request, state: dict[str, Any] = Depends(get_state)) -> JSONResponse:
    body = await _read_json(request) or {}
    snapshot = body.get("snapshot")
    if not isinstance(snapshot, dict):
        raise HTTPException(status_code=422, detail="Field 'snapshot' is required")
    state.clear()
    state.update(copy.deepcopy(snapshot))
    return _ok({"restored": True})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.mock_pfsense:app", host="0.0.0.0", port=8100, reload=False)
