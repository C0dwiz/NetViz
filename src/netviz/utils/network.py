import asyncio
import ipaddress
import socket
from typing import List, Optional


def validate_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_cidr(cidr: str) -> bool:
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def expand_ip_range(ip_range: str) -> List[str]:
    if "-" in ip_range:
        start, end = ip_range.split("-")
        start_ip = ipaddress.ip_address(start.strip())
        end_ip = ipaddress.ip_address(end.strip())

        ips = []
        current = int(start_ip)
        end_int = int(end_ip)

        while current <= end_int:
            ips.append(str(ipaddress.ip_address(current)))
            current += 1

        return ips

    return [ip_range]


async def check_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def scan_ports_fast(
    host: str, ports: List[int], max_concurrent: int = 100
) -> List[int]:
    semaphore = asyncio.Semaphore(max_concurrent)

    async def check_with_semaphore(port: int) -> Optional[int]:
        async with semaphore:
            if await check_port_open(host, port):
                return port
        return None

    tasks = [check_with_semaphore(port) for port in ports]
    results = await asyncio.gather(*tasks)

    return [port for port in results if port is not None]


def get_local_network() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        network = ".".join(local_ip.split(".")[:3]) + ".0/24"
        return network
    except Exception:
        return None
