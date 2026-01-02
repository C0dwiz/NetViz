import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

import requests


@dataclass
class Vulnerability:
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    affected_versions: List[str]
    service: str
    published_date: str
    remediation: str


class CVEDatabase:
    def __init__(self, cache_dir: Optional[Path] = None):
        self.cache_dir = cache_dir or Path.home() / ".netviz" / "cve_cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cve_cache: Dict[str, List[Vulnerability]] = {}
        self._load_local_db()

    def _load_local_db(self):
        local_db = self.cache_dir / "cve_local.json"
        if local_db.exists():
            with open(local_db, "r") as f:
                data = json.load(f)
                for service, vulns in data.items():
                    self.cve_cache[service] = [Vulnerability(**v) for v in vulns]

    def _save_local_db(self):
        local_db = self.cache_dir / "cve_local.json"
        data = {}
        for service, vulns in self.cve_cache.items():
            data[service] = [v.__dict__ for v in vulns]

        with open(local_db, "w") as f:
            json.dump(data, f, indent=2)

    def check_service(
        self, service_name: str, version: Optional[str] = None
    ) -> List[Vulnerability]:
        service_key = service_name.lower()

        if service_key not in self.cve_cache:
            self._fetch_cves_for_service(service_name)

        vulnerabilities = self.cve_cache.get(service_key, [])

        if version:
            filtered = []
            for vuln in vulnerabilities:
                if self._version_matches(vuln.affected_versions, version):
                    filtered.append(vuln)
            return filtered

        return vulnerabilities

    def _version_matches(self, affected_versions: List[str], version: str) -> bool:
        for pattern in affected_versions:
            if pattern == "*" or pattern == "all":
                return True
            if pattern.startswith("<="):
                try:
                    if self._parse_version(version) <= self._parse_version(pattern[2:]):
                        return True
                except:  # noqa: E722
                    pass
            elif pattern.startswith("<"):
                try:
                    if self._parse_version(version) < self._parse_version(pattern[1:]):
                        return True
                except:  # noqa: E722
                    pass
            elif pattern.startswith(">="):
                try:
                    if self._parse_version(version) >= self._parse_version(pattern[2:]):
                        return True
                except:  # noqa: E722
                    pass
            elif pattern.startswith(">"):
                try:
                    if self._parse_version(version) > self._parse_version(pattern[1:]):
                        return True
                except:  # noqa: E722
                    pass
            elif version.startswith(pattern):
                return True
        return False

    def _parse_version(self, version_str: str) -> tuple:
        parts = version_str.split(".")
        return tuple(int(p) if p.isdigit() else 0 for p in parts)

    def _fetch_cves_for_service(self, service_name: str):
        try:
            cache_file = self.cache_dir / f"{service_name}.json"

            if cache_file.exists():
                cache_time = datetime.fromtimestamp(cache_file.stat().st_mtime)
                if datetime.now() - cache_time < timedelta(days=7):
                    with open(cache_file, "r") as f:
                        data = json.load(f)
                        self.cve_cache[service_name.lower()] = [
                            Vulnerability(**v) for v in data
                        ]
                    return

            vulns = self._query_nvd_api(service_name)
            self.cve_cache[service_name.lower()] = vulns

            with open(cache_file, "w") as f:
                json.dump([v.__dict__ for v in vulns], f, indent=2)

            self._save_local_db()

        except Exception as e:
            print(f"Warning: Failed to fetch CVEs for {service_name}: {e}")

    def _query_nvd_api(self, service_name: str) -> List[Vulnerability]:
        base_vulns = self._get_base_vulnerabilities(service_name)

        try:
            url = "https://services.nvd.nist.gov/rest/json/cves/1.0"
            params = {"keyword": service_name, "resultsPerPage": 20}

            response = requests.get(url, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json()
                for item in data.get("result", {}).get("CVE_Items", []):
                    cve_id = item["cve"]["CVE_data_meta"]["ID"]
                    description = item["cve"]["description"]["description_data"][0][
                        "value"
                    ]

                    cvss_v3 = None
                    if "impact" in item and "baseMetricV3" in item["impact"]:
                        cvss_v3 = item["impact"]["baseMetricV3"]["cvssV3"]

                    severity = "UNKNOWN"
                    cvss_score = 0.0

                    if cvss_v3:
                        cvss_score = cvss_v3.get("baseScore", 0.0)
                        severity = cvss_v3.get("baseSeverity", "UNKNOWN")

                    vulnerability = Vulnerability(
                        cve_id=cve_id,
                        description=description,
                        severity=severity,
                        cvss_score=cvss_score,
                        affected_versions=["*"],
                        service=service_name,
                        published_date=item.get("publishedDate", ""),
                        remediation="Check vendor advisory",
                    )
                    base_vulns.append(vulnerability)
        except Exception:
            pass

        return base_vulns

    def _get_base_vulnerabilities(self, service_name: str) -> List[Vulnerability]:
        base_db = {
            "ssh": [
                Vulnerability(
                    cve_id="CVE-2018-15473",
                    description="OpenSSH Username Enumeration",
                    severity="MEDIUM",
                    cvss_score=5.3,
                    affected_versions=["7.7", "7.6", "7.5", "7.4", "7.3", "7.2"],
                    service="SSH",
                    published_date="2018-08-17",
                    remediation="Upgrade to OpenSSH 7.8 or later",
                )
            ],
            "smb": [
                Vulnerability(
                    cve_id="CVE-2017-0144",
                    description="EternalBlue SMB Remote Code Execution",
                    severity="CRITICAL",
                    cvss_score=10.0,
                    affected_versions=["1.0"],
                    service="SMB",
                    published_date="2017-03-14",
                    remediation="Disable SMBv1 and apply MS17-010 patch",
                )
            ],
            "rdp": [
                Vulnerability(
                    cve_id="CVE-2019-0708",
                    description="BlueKeep RDP Remote Code Execution",
                    severity="CRITICAL",
                    cvss_score=9.8,
                    affected_versions=["5.2", "6.0", "6.1", "7.0", "7.1", "8.0"],
                    service="RDP",
                    published_date="2019-05-14",
                    remediation="Apply Windows updates KB4494441, KB4494440",
                )
            ],
            "http": [
                Vulnerability(
                    cve_id="CVE-2021-44228",
                    description="Log4Shell Remote Code Execution",
                    severity="CRITICAL",
                    cvss_score=10.0,
                    affected_versions=[
                        "2.0-beta9",
                        "2.0",
                        "2.1",
                        "2.2",
                        "2.3",
                        "2.4",
                        "2.5",
                        "2.6",
                        "2.7",
                        "2.8",
                        "2.9",
                        "2.10",
                        "2.11",
                        "2.12",
                        "2.13",
                        "2.14",
                        "2.15",
                    ],
                    service="HTTP",
                    published_date="2021-12-09",
                    remediation="Update Log4j to 2.17.0 or later",
                )
            ],
        }

        return base_db.get(service_name.lower(), [])
