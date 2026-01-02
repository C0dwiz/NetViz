from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, Generic, List, Optional, Set, TypeVar


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PortState(Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    version: Optional[str] = None
    product: Optional[str] = None
    extra_info: Optional[str] = None


@dataclass
class Port:
    number: int
    protocol: str
    state: PortState
    service: Optional[ServiceInfo] = None
    risk: RiskLevel = RiskLevel.LOW
    vulnerabilities: List[str] = field(default_factory=list)


@dataclass
class Host:
    ip: str
    hostnames: List[str] = field(default_factory=list)
    os_info: Optional[str] = None
    ports: Dict[int, Port] = field(default_factory=dict)
    last_seen: datetime = field(default_factory=datetime.now)

    @property
    def open_ports(self) -> List[Port]:
        return [p for p in self.ports.values() if p.state == PortState.OPEN]

    @property
    def has_high_risk(self) -> bool:
        return any(
            p.risk in [RiskLevel.HIGH, RiskLevel.CRITICAL] for p in self.ports.values()
        )


@dataclass
class NetworkScan:
    target: str
    hosts: Dict[str, Host] = field(default_factory=dict)
    scan_time: float = 0.0
    timestamp: datetime = field(default_factory=datetime.now)

    def get_hosts_by_risk(self, risk_level: RiskLevel) -> List[Host]:
        return [
            h
            for h in self.hosts.values()
            if any(p.risk == risk_level for p in h.ports.values())
        ]

    def merge(self, other: "NetworkScan") -> "NetworkScan":
        merged = NetworkScan(target=self.target)
        merged.hosts = {**self.hosts, **other.hosts}
        return merged


@dataclass
class NetworkDiff:
    added_hosts: Set[str] = field(default_factory=set)
    removed_hosts: Set[str] = field(default_factory=set)
    changed_hosts: Dict[str, List[str]] = field(default_factory=dict)

    def has_changes(self) -> bool:
        return bool(self.added_hosts or self.removed_hosts or self.changed_hosts)


T = TypeVar("T")


@dataclass
class ScanResult(Generic[T]):
    data: Optional[T]
    success: bool
    error: Optional[str] = None
    metadata: Dict[str, object] = field(default_factory=dict)
