#!/usr/bin/env python3
"""
net-scanner — Network host & port scanner
Author : Noxa (Valentin Lagarde)
Usage  : python3 scanner.py -t 192.168.1.0/24 -p 1-1024
"""

import socket
import argparse
import ipaddress
import concurrent.futures
from datetime import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}

def parse_ports(port_range: str) -> list[int]:
    if "-" in port_range:
        start, end = port_range.split("-")
        return list(range(int(start), int(end) + 1))
    return [int(p) for p in port_range.split(",")]

def scan_port(host: str, port: int, timeout: float = 0.5) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                banner = ""
                try:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(1024).decode(errors="ignore").split("\n")[0].strip()
                except Exception:
                    pass
                return {"port": port, "service": service, "banner": banner}
    except Exception:
        pass
    return None

def is_host_up(host: str, timeout: float = 1.0) -> bool:
    """Ping-like check via TCP port 80 or 443."""
    for port in (80, 443, 22):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((host, port)) == 0:
                    return True
        except Exception:
            pass
    return False

def scan_host(host: str, ports: list[int], threads: int = 100) -> dict:
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, host, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    open_ports.sort(key=lambda x: x["port"])
    return {"host": host, "open_ports": open_ports}

def scan_network(cidr: str, ports: list[int]) -> list[dict]:
    network = ipaddress.ip_network(cidr, strict=False)
    results = []
    hosts = list(network.hosts())
    print(f"[*] Scanning {len(hosts)} hosts on {cidr} ...")
    for host in hosts:
        host_str = str(host)
        if is_host_up(host_str):
            print(f"[+] Host UP: {host_str}")
            result = scan_host(host_str, ports)
            if result["open_ports"]:
                results.append(result)
    return results

def print_results(results: list[dict]) -> None:
    print("\n" + "=" * 60)
    print("SCAN RESULTS")
    print("=" * 60)
    for r in results:
        print(f"\nHost: {r['host']}")
        print(f"{'PORT':<8} {'SERVICE':<15} {'BANNER'}")
        print("-" * 55)
        for p in r["open_ports"]:
            print(f"{p['port']:<8} {p['service']:<15} {p['banner'][:35]}")
    print("\n" + "=" * 60)

def main():
    parser = argparse.ArgumentParser(
        description="Simple network & port scanner for educational purposes"
    )
    parser.add_argument("-t", "--target", required=True,
                        help="Target IP, hostname or CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port range or list (default: 1-1024)")
    parser.add_argument("--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    start = datetime.now()

    print(f"[*] Starting scan at {start.strftime('%Y-%m-%d %H:%M:%S')}")

    if "/" in args.target:
        results = scan_network(args.target, ports)
    else:
        if not is_host_up(args.target):
            print(f"[!] Host {args.target} appears to be down or filtered")
        result = scan_host(args.target, ports, args.threads)
        results = [result] if result["open_ports"] else []

    print_results(results)
    elapsed = (datetime.now() - start).total_seconds()
    print(f"[*] Scan completed in {elapsed:.2f}s")

if __name__ == "__main__":
    main()
