"""Read listening TCP sockets and bound UDP sockets from the local OS."""
from ipaddress import ip_address

from socket import SOCK_DGRAM, SOCK_STREAM

import psutil


def local_endpoints():
    endpoints = set()
    for connection in psutil.net_connections(kind="inet"):
        if not connection.laddr:
            continue
        if connection.type == SOCK_STREAM:
            if connection.status != psutil.CONN_LISTEN:
                continue
            protocol = "tcp"
        elif connection.type == SOCK_DGRAM:
            if connection.raddr:
                continue
            protocol = "udp"
        else:
            continue
        endpoints.add((connection.laddr.ip, connection.laddr.port, protocol))

    return [
        {"address": address, "port": port, "protocol": protocol, "binding": binding(address)}
        for address, port, protocol in sorted(endpoints, key=lambda item: (item[1], item[2], item[0]))
    ]


def binding(address):
    ip = ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "All interfaces"
    if ip.is_loopback:
        return "Loopback"
    return "Specific interface"
