import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Dict, List

import nmap

from .models import (
    Host,
    NetworkScan,
    Port,
    PortState,
    RiskLevel,
    ScanResult,
    ServiceInfo,
)


class NetworkScanner:
    def __init__(self, max_workers: int = 10):
        self.nm = nmap.PortScanner()
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self._service_risks = self._load_service_risks()

    def _load_service_risks(self) -> Dict[str, RiskLevel]:
        return {
            "22": RiskLevel.MEDIUM,
            "80": RiskLevel.LOW,
            "443": RiskLevel.LOW,
            "445": RiskLevel.HIGH,
            "3389": RiskLevel.MEDIUM,
            "3306": RiskLevel.MEDIUM,
            "5432": RiskLevel.MEDIUM,
            "5900": RiskLevel.HIGH,
            "8080": RiskLevel.LOW,
            "9200": RiskLevel.HIGH,
        }

    def scan_single(self, target: str, ports: str = "22-443") -> ScanResult[Host]:
        try:
            self.nm.scan(hosts=target, ports=ports, arguments="-sS -sV --open")

            if target not in self.nm.all_hosts():
                return ScanResult(data=None, success=False, error="Host not found")

            host_info = self.nm[target]
            host = self._parse_host(host_info, target)
            return ScanResult(data=host, success=True)

        except Exception as e:
            return ScanResult(data=None, success=False, error=str(e))

    def scan_network(
        self, network: str, ports: str = "22-443"
    ) -> ScanResult[NetworkScan]:
        try:
            import time

            start_time = time.time()

            self.nm.scan(hosts=network, ports=ports, arguments="-sS -sV --open")

            network_scan = NetworkScan(target=network)

            for host_ip in self.nm.all_hosts():
                host_info = self.nm[host_ip]
                host = self._parse_host(host_info, host_ip)
                network_scan.hosts[host_ip] = host

            network_scan.scan_time = time.time() - start_time
            return ScanResult(data=network_scan, success=True)

        except Exception as e:
            return ScanResult(data=None, success=False, error=str(e))

    async def scan_async(
        self, targets: List[str], ports: str = "22-443"
    ) -> List[ScanResult[Host]]:
        loop = asyncio.get_event_loop()
        futures = [
            loop.run_in_executor(self.executor, self.scan_single, target, ports)
            for target in targets
        ]
        return await asyncio.gather(*futures)

    def _parse_host(self, host_info: dict, ip: str) -> Host:
        hostnames = []
        if "hostnames" in host_info:
            for h in host_info["hostnames"]:
                if h["name"]:
                    hostnames.append(h["name"])

        os_info = None
        if "osmatch" in host_info and host_info["osmatch"]:
            os_info = host_info["osmatch"][0]["name"]

        host = Host(ip=ip, hostnames=hostnames, os_info=os_info)

        if "tcp" in host_info:
            for port_str, port_data in host_info["tcp"].items():
                port = self._parse_port(int(port_str), port_data)
                host.ports[port.number] = port

        return host

    def _parse_port(self, port_num: int, port_data: dict) -> Port:
        state = PortState(port_data.get("state", "open"))

        service = None
        if port_data.get("name"):
            service = ServiceInfo(
                name=port_data["name"],
                version=port_data.get("version", ""),
                product=port_data.get("product", ""),
                extra_info=port_data.get("extrainfo", ""),
            )

        risk = self._service_risks.get(str(port_num), RiskLevel.LOW)

        return Port(
            number=port_num, protocol="tcp", state=state, service=service, risk=risk
        )

    def compare_scans(self, scan1: dict, scan2: dict) -> dict:
        from .models import NetworkDiff

        diff = NetworkDiff()

        hosts1 = set(scan1.get("hosts", {}).keys())
        hosts2 = set(scan2.get("hosts", {}).keys())

        diff.added_hosts = hosts2 - hosts1
        diff.removed_hosts = hosts1 - hosts2

        common_hosts = hosts1 & hosts2
        for host_ip in common_hosts:
            changes = []
            host1 = scan1["hosts"][host_ip]
            host2 = scan2["hosts"][host_ip]

            ports1 = set(host1.get("ports", {}).keys())
            ports2 = set(host2.get("ports", {}).keys())

            if ports1 != ports2:
                changes.append(f"Ports changed: {ports1} -> {ports2}")

            if changes:
                diff.changed_hosts[host_ip] = changes

        return asdict(diff)
