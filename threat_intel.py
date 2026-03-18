#!/usr/bin/env python3
"""
CYBERWATCH - Python Threat Intelligence Backend
================================================
Module de traitement des données de menaces cybersécurité.
- Géolocalisation IP
- Analyse des patterns d'attaque
- Génération de rapports de menaces
- API de données en temps réel
"""

import json
import random
import ipaddress
import hashlib
import datetime
import socket
import struct
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict
from typing import Optional
from http.server import HTTPServer, SimpleHTTPRequestHandler
import threading
import os

# ============================================================
# IP GEOLOCATION DATABASE (Simulated)
# ============================================================

IP_GEO_RANGES = {
    "US": [("3.0.0.0", "3.255.255.255"), ("15.0.0.0", "15.255.255.255"),
           ("23.0.0.0", "23.255.255.255"), ("64.0.0.0", "64.255.255.255"),
           ("104.0.0.0", "104.255.255.255"), ("172.16.0.0", "172.31.255.255")],
    "CN": [("58.0.0.0", "58.255.255.255"), ("61.0.0.0", "61.255.255.255"),
           ("114.0.0.0", "114.255.255.255"), ("116.0.0.0", "116.255.255.255"),
           ("220.0.0.0", "220.255.255.255")],
    "RU": [("46.0.0.0", "46.255.255.255"), ("91.0.0.0", "91.255.255.255"),
           ("95.0.0.0", "95.255.255.255"), ("185.0.0.0", "185.255.255.255")],
    "DE": [("85.0.0.0", "85.255.255.255"), ("89.0.0.0", "89.255.255.255"),
           ("178.0.0.0", "178.255.255.255")],
    "GB": [("51.0.0.0", "51.255.255.255"), ("81.0.0.0", "81.255.255.255"),
           ("86.0.0.0", "86.255.255.255")],
    "FR": [("82.0.0.0", "82.255.255.255"), ("90.0.0.0", "90.255.255.255"),
           ("176.0.0.0", "176.255.255.255")],
    "JP": [("126.0.0.0", "126.255.255.255"), ("153.0.0.0", "153.255.255.255"),
           ("210.0.0.0", "210.255.255.255")],
    "KR": [("121.0.0.0", "121.255.255.255"), ("175.0.0.0", "175.255.255.255"),
           ("211.0.0.0", "211.255.255.255")],
    "IN": [("49.0.0.0", "49.255.255.255"), ("103.0.0.0", "103.255.255.255"),
           ("106.0.0.0", "106.255.255.255")],
    "BR": [("177.0.0.0", "177.255.255.255"), ("186.0.0.0", "186.255.255.255"),
           ("200.0.0.0", "200.255.255.255")],
    "IR": [("5.0.0.0", "5.255.255.255"), ("78.0.0.0", "78.255.255.255")],
    "KP": [("175.45.176.0", "175.45.179.255")],
}

KNOWN_MALICIOUS_ASNS = {
    "AS4134": {"name": "China Telecom", "country": "CN", "risk": "high"},
    "AS4837": {"name": "China Unicom", "country": "CN", "risk": "medium"},
    "AS12389": {"name": "Rostelecom", "country": "RU", "risk": "high"},
    "AS16509": {"name": "Amazon AWS", "country": "US", "risk": "low"},
    "AS13335": {"name": "Cloudflare", "country": "US", "risk": "low"},
    "AS14061": {"name": "DigitalOcean", "country": "US", "risk": "medium"},
    "AS16276": {"name": "OVH SAS", "country": "FR", "risk": "medium"},
    "AS24940": {"name": "Hetzner Online", "country": "DE", "risk": "medium"},
    "AS45090": {"name": "Shenzhen Tencent", "country": "CN", "risk": "medium"},
    "AS9829": {"name": "BSNL India", "country": "IN", "risk": "medium"},
}

THREAT_FEEDS = {
    "tor_exit_nodes": {"description": "Known TOR Exit Nodes", "severity": "medium"},
    "botnet_c2": {"description": "Botnet Command & Control Servers", "severity": "critical"},
    "malware_distribution": {"description": "Malware Distribution Points", "severity": "high"},
    "phishing_domains": {"description": "Known Phishing Infrastructure", "severity": "high"},
    "brute_force_origins": {"description": "Brute Force Attack Sources", "severity": "medium"},
    "scanner_ips": {"description": "Known Scanner/Recon IPs", "severity": "low"},
}


# ============================================================
# DATA MODELS
# ============================================================

@dataclass
class IPIntelligence:
    """Complete intelligence profile for an IP address."""
    ip: str
    country: str = "Unknown"
    city: str = "Unknown"
    latitude: float = 0.0
    longitude: float = 0.0
    asn: str = ""
    isp: str = ""
    is_vpn: bool = False
    is_tor: bool = False
    is_proxy: bool = False
    is_datacenter: bool = False
    threat_score: int = 0  # 0-100
    threat_feeds: list = field(default_factory=list)
    attack_history: list = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    total_attacks: int = 0

    def to_dict(self):
        return asdict(self)


@dataclass
class AttackEvent:
    """A single cyber attack event."""
    id: str
    timestamp: str
    source_ip: str
    source_country: str
    source_city: str
    source_lat: float
    source_lon: float
    target_ip: str
    target_country: str
    target_city: str
    target_lat: float
    target_lon: float
    attack_type: str
    severity: str  # low, medium, high, critical
    protocol: str = "TCP"
    port: int = 0
    payload_size: int = 0
    signature: str = ""
    mitre_technique: str = ""
    cve: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class ThreatReport:
    """Aggregated threat report."""
    period_start: str
    period_end: str
    total_attacks: int = 0
    unique_sources: int = 0
    unique_targets: int = 0
    attack_type_distribution: dict = field(default_factory=dict)
    top_source_countries: list = field(default_factory=list)
    top_target_countries: list = field(default_factory=list)
    top_source_ips: list = field(default_factory=list)
    severity_distribution: dict = field(default_factory=dict)
    threat_level: str = "LOW"
    mitre_techniques: list = field(default_factory=list)


# ============================================================
# IP INTELLIGENCE ENGINE
# ============================================================

class IPIntelligenceEngine:
    """Engine for analyzing and enriching IP address data."""

    def __init__(self):
        self.ip_cache = {}
        self.attack_log = defaultdict(list)

    def geolocate(self, ip_str: str) -> dict:
        """Geolocate an IP address to country and approximate coordinates."""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return {"country": "Unknown", "lat": 0, "lon": 0}

        ip_int = int(ip)
        for country, ranges in IP_GEO_RANGES.items():
            for start, end in ranges:
                start_int = int(ipaddress.ip_address(start))
                end_int = int(ipaddress.ip_address(end))
                if start_int <= ip_int <= end_int:
                    coords = CITY_COORDS.get(country, {"lat": 0, "lon": 0})
                    return {"country": country, **coords}

        return {"country": "Unknown", "lat": 0, "lon": 0}

    def analyze_ip(self, ip_str: str) -> IPIntelligence:
        """Generate a full intelligence profile for an IP."""
        if ip_str in self.ip_cache:
            return self.ip_cache[ip_str]

        geo = self.geolocate(ip_str)

        # Generate deterministic but realistic attributes based on IP hash
        ip_hash = int(hashlib.md5(ip_str.encode()).hexdigest(), 16)

        asn_keys = list(KNOWN_MALICIOUS_ASNS.keys())
        asn_key = asn_keys[ip_hash % len(asn_keys)]
        asn_info = KNOWN_MALICIOUS_ASNS[asn_key]

        threat_score = self._calculate_threat_score(ip_str, geo["country"], asn_info)

        feeds = []
        feed_keys = list(THREAT_FEEDS.keys())
        for i, feed in enumerate(feed_keys):
            if (ip_hash >> i) & 1 and threat_score > 40:
                feeds.append(feed)

        intel = IPIntelligence(
            ip=ip_str,
            country=geo["country"],
            latitude=geo.get("lat", 0),
            longitude=geo.get("lon", 0),
            asn=asn_key,
            isp=asn_info["name"],
            is_vpn=bool((ip_hash >> 10) & 1) and threat_score > 30,
            is_tor=bool((ip_hash >> 11) & 1) and threat_score > 50,
            is_proxy=bool((ip_hash >> 12) & 1) and threat_score > 20,
            is_datacenter=bool((ip_hash >> 13) & 1),
            threat_score=threat_score,
            threat_feeds=feeds,
            attack_history=self.attack_log.get(ip_str, [])[-20:],
            first_seen=datetime.datetime.now().isoformat(),
            last_seen=datetime.datetime.now().isoformat(),
            total_attacks=len(self.attack_log.get(ip_str, []))
        )

        self.ip_cache[ip_str] = intel
        return intel

    def _calculate_threat_score(self, ip: str, country: str, asn_info: dict) -> int:
        """Calculate threat score 0-100 based on multiple factors."""
        score = 0

        # Country risk factor
        high_risk_countries = {"CN": 15, "RU": 18, "KP": 25, "IR": 20, "NG": 10}
        score += high_risk_countries.get(country, 0)

        # ASN risk factor
        asn_risk = {"high": 20, "medium": 10, "low": 0}
        score += asn_risk.get(asn_info.get("risk", "low"), 0)

        # Attack history factor
        history_count = len(self.attack_log.get(ip, []))
        score += min(history_count * 5, 30)

        # IP hash-based noise (simulates additional threat intel)
        ip_hash = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)
        score += (ip_hash % 20)

        return min(score, 100)

    def log_attack(self, ip: str, attack: AttackEvent):
        """Log an attack from a given IP."""
        self.attack_log[ip].append({
            "timestamp": attack.timestamp,
            "type": attack.attack_type,
            "target": attack.target_country,
            "severity": attack.severity
        })
        # Invalidate cache
        self.ip_cache.pop(ip, None)


# ============================================================
# ATTACK PATTERN ANALYZER
# ============================================================

MITRE_TECHNIQUES = {
    "ddos": ["T1498 - Network Denial of Service", "T1499 - Endpoint Denial of Service"],
    "ransomware": ["T1486 - Data Encrypted for Impact", "T1490 - Inhibit System Recovery",
                    "T1078 - Valid Accounts"],
    "phishing": ["T1566 - Phishing", "T1598 - Phishing for Information",
                  "T1204 - User Execution"],
    "sqli": ["T1190 - Exploit Public-Facing Application", "T1059 - Command Scripting"],
    "brute_force": ["T1110 - Brute Force", "T1078 - Valid Accounts"],
    "zero_day": ["T1203 - Exploitation for Client Execution",
                  "T1211 - Exploitation for Defense Evasion"],
    "mitm": ["T1557 - Adversary-in-the-Middle", "T1040 - Network Sniffing"],
}

CVE_DATABASE = {
    "ddos": ["CVE-2023-44487 (HTTP/2 Rapid Reset)", "CVE-2022-26143 (UDP Amplification)"],
    "ransomware": ["CVE-2023-34362 (MOVEit Transfer)", "CVE-2021-34527 (PrintNightmare)"],
    "sqli": ["CVE-2023-36884 (Office RCE)", "CVE-2022-22965 (Spring4Shell)"],
    "zero_day": ["CVE-2024-0001 (Hypothetical Kernel)", "CVE-2023-42793 (JetBrains)"],
    "phishing": ["CVE-2023-23397 (Outlook Elevation)", "CVE-2022-30190 (Follina)"],
}

ATTACK_SIGNATURES = {
    "ddos": ["SYN Flood detected", "UDP amplification vector", "HTTP/2 rapid reset",
             "DNS reflection attack", "NTP monlist exploitation", "Memcached amplification"],
    "ransomware": ["Encryption routine detected", "Shadow copy deletion",
                    "Lateral movement via SMB", "Cobalt Strike beacon",
                    "C2 callback to known infrastructure"],
    "phishing": ["Credential harvesting page", "OAuth token theft attempt",
                  "Lookalike domain detected", "Malicious attachment (macro-enabled)"],
    "sqli": ["UNION SELECT injection", "Time-based blind SQLi", "Error-based extraction",
             "Stacked queries detected", "WAF bypass attempt (encoding)"],
    "brute_force": ["SSH password spray", "RDP credential stuffing",
                     "HTTP basic auth brute force", "FTP login attempts > threshold"],
    "zero_day": ["Unknown exploit pattern", "Anomalous syscall sequence",
                  "Memory corruption indicator", "Heap spray detected"],
    "mitm": ["ARP spoofing detected", "SSL downgrade attempt", "DNS hijacking",
             "BGP route leak indicator", "Certificate mismatch alert"],
}


class AttackPatternAnalyzer:
    """Analyzes attack patterns and generates intelligence reports."""

    def __init__(self):
        self.events = []
        self.ip_engine = IPIntelligenceEngine()

    def process_event(self, event: AttackEvent) -> dict:
        """Process a single attack event and return enriched analysis."""
        self.events.append(event)
        self.ip_engine.log_attack(event.source_ip, event)

        ip_intel = self.ip_engine.analyze_ip(event.source_ip)

        techniques = MITRE_TECHNIQUES.get(event.attack_type, [])
        cves = CVE_DATABASE.get(event.attack_type, [])
        signatures = ATTACK_SIGNATURES.get(event.attack_type, [])

        return {
            "event": event.to_dict(),
            "ip_intelligence": ip_intel.to_dict(),
            "mitre_techniques": techniques,
            "related_cves": cves,
            "matched_signatures": random.sample(signatures, min(2, len(signatures))),
            "risk_assessment": self._assess_risk(event, ip_intel),
            "recommended_actions": self._recommend_actions(event, ip_intel),
        }

    def _assess_risk(self, event: AttackEvent, ip_intel: IPIntelligence) -> dict:
        """Assess the risk level of an attack event."""
        severity_scores = {"low": 1, "medium": 3, "high": 7, "critical": 10}
        base_score = severity_scores.get(event.severity, 1)

        # Amplify based on IP threat score
        amplifier = 1 + (ip_intel.threat_score / 100)

        # Factor in attack type danger
        type_danger = {"zero_day": 2.0, "ransomware": 1.8, "ddos": 1.2,
                       "sqli": 1.5, "phishing": 1.3, "brute_force": 1.0, "mitm": 1.4}
        type_mult = type_danger.get(event.attack_type, 1.0)

        final_score = min(base_score * amplifier * type_mult, 10)

        level = "LOW"
        if final_score > 3: level = "MEDIUM"
        if final_score > 5: level = "HIGH"
        if final_score > 7: level = "CRITICAL"

        return {
            "score": round(final_score, 2),
            "level": level,
            "factors": [
                f"Base severity: {event.severity}",
                f"Source IP threat score: {ip_intel.threat_score}/100",
                f"Attack type danger multiplier: {type_mult}x",
                f"TOR exit node: {ip_intel.is_tor}",
                f"Known in {len(ip_intel.threat_feeds)} threat feeds",
            ]
        }

    def _recommend_actions(self, event: AttackEvent, ip_intel: IPIntelligence) -> list:
        """Generate recommended response actions."""
        actions = []

        if ip_intel.threat_score > 70:
            actions.append(f"BLOCK IP {event.source_ip} at perimeter firewall immediately")
            actions.append(f"Add {event.source_ip} to global blocklist")

        if event.severity in ("high", "critical"):
            actions.append("Escalate to SOC Tier 2 for investigation")
            actions.append("Initiate incident response procedure")

        if event.attack_type == "ransomware":
            actions.append("Verify backup integrity and isolation")
            actions.append("Check for lateral movement indicators")
            actions.append("Isolate affected network segments")

        if event.attack_type == "ddos":
            actions.append("Enable DDoS mitigation / rate limiting")
            actions.append("Contact upstream provider for null-routing")

        if event.attack_type == "phishing":
            actions.append("Block sender domain at email gateway")
            actions.append("Alert affected users for credential reset")

        if event.attack_type == "sqli":
            actions.append("Review WAF rules for bypass patterns")
            actions.append("Audit database access logs")

        if ip_intel.is_tor:
            actions.append("Review TOR exit node policy")

        if not actions:
            actions.append("Monitor and log for pattern analysis")
            actions.append("Update threat intelligence feeds")

        return actions

    def generate_report(self, hours: int = 1) -> ThreatReport:
        """Generate a threat report for the specified time period."""
        now = datetime.datetime.now()
        start = now - datetime.timedelta(hours=hours)

        recent = [e for e in self.events
                  if datetime.datetime.fromisoformat(e.timestamp) >= start]

        if not recent:
            return ThreatReport(
                period_start=start.isoformat(),
                period_end=now.isoformat()
            )

        source_counter = Counter(e.source_country for e in recent)
        target_counter = Counter(e.target_country for e in recent)
        type_counter = Counter(e.attack_type for e in recent)
        sev_counter = Counter(e.severity for e in recent)
        ip_counter = Counter(e.source_ip for e in recent)

        # Determine threat level
        rate = len(recent) / max(hours, 1)
        if rate > 500: level = "CRITICAL"
        elif rate > 200: level = "HIGH"
        elif rate > 50: level = "MEDIUM"
        else: level = "LOW"

        # Collect MITRE techniques
        techniques = set()
        for e in recent:
            for t in MITRE_TECHNIQUES.get(e.attack_type, []):
                techniques.add(t)

        return ThreatReport(
            period_start=start.isoformat(),
            period_end=now.isoformat(),
            total_attacks=len(recent),
            unique_sources=len(set(e.source_ip for e in recent)),
            unique_targets=len(set(e.target_ip for e in recent)),
            attack_type_distribution=dict(type_counter.most_common()),
            top_source_countries=source_counter.most_common(10),
            top_target_countries=target_counter.most_common(10),
            top_source_ips=ip_counter.most_common(10),
            severity_distribution=dict(sev_counter),
            threat_level=level,
            mitre_techniques=sorted(techniques),
        )


# ============================================================
# CITY COORDINATES (for geolocation)
# ============================================================

CITY_COORDS = {
    "US": {"lat": 38.9, "lon": -77.0}, "CN": {"lat": 39.9, "lon": 116.4},
    "RU": {"lat": 55.8, "lon": 37.6}, "DE": {"lat": 52.5, "lon": 13.4},
    "GB": {"lat": 51.5, "lon": -0.1}, "FR": {"lat": 48.9, "lon": 2.4},
    "JP": {"lat": 35.7, "lon": 139.7}, "KR": {"lat": 37.6, "lon": 127.0},
    "IN": {"lat": 28.6, "lon": 77.2}, "BR": {"lat": -23.6, "lon": -46.6},
    "IR": {"lat": 35.7, "lon": 51.4}, "KP": {"lat": 39.0, "lon": 125.8},
}


# ============================================================
# ATTACK SIMULATOR
# ============================================================

CITIES_DB = [
    ("New York", "US", 40.71, -74.01), ("Los Angeles", "US", 34.05, -118.24),
    ("London", "GB", 51.51, -0.13), ("Paris", "FR", 48.86, 2.35),
    ("Berlin", "DE", 52.52, 13.41), ("Moscow", "RU", 55.76, 37.62),
    ("Beijing", "CN", 39.90, 116.40), ("Shanghai", "CN", 31.23, 121.47),
    ("Tokyo", "JP", 35.68, 139.69), ("Seoul", "KR", 37.57, 126.98),
    ("Mumbai", "IN", 19.08, 72.88), ("São Paulo", "BR", -23.55, -46.63),
    ("Sydney", "AU", -33.87, 151.21), ("Toronto", "CA", 43.65, -79.38),
    ("Dubai", "AE", 25.20, 55.27), ("Singapore", "SG", 1.35, 103.82),
    ("Tehran", "IR", 35.69, 51.39), ("Pyongyang", "KP", 39.02, 125.75),
    ("Lagos", "NG", 6.52, 3.38), ("Bucharest", "RO", 44.43, 26.10),
    ("Kyiv", "UA", 50.45, 30.52),
]

SOURCE_WEIGHTS = {"CN": 20, "RU": 18, "KP": 10, "IR": 8, "US": 8,
                  "BR": 5, "IN": 6, "NG": 4, "RO": 5, "UA": 4}
TARGET_WEIGHTS = {"US": 22, "GB": 12, "DE": 10, "FR": 8, "JP": 6,
                  "KR": 5, "AU": 4, "CA": 5, "SG": 3}

ATTACK_TYPES_W = [
    ("ddos", 25), ("ransomware", 15), ("phishing", 22), ("sqli", 14),
    ("brute_force", 12), ("zero_day", 5), ("mitm", 7),
]

PORTS_BY_ATTACK = {
    "ddos": [80, 443, 53, 123], "ransomware": [445, 3389, 139],
    "phishing": [25, 587, 443], "sqli": [80, 443, 3306, 5432],
    "brute_force": [22, 3389, 21, 23], "zero_day": [0, 8080, 8443],
    "mitm": [80, 443, 53],
}


def weighted_choice(weights: dict) -> str:
    total = sum(weights.values())
    r = random.uniform(0, total)
    for k, w in weights.items():
        r -= w
        if r <= 0:
            return k
    return list(weights.keys())[0]


def weighted_choice_list(items: list) -> str:
    total = sum(w for _, w in items)
    r = random.uniform(0, total)
    for name, w in items:
        r -= w
        if r <= 0:
            return name
    return items[0][0]


def generate_attack_event() -> AttackEvent:
    """Generate a single simulated attack event."""
    src_country = weighted_choice(SOURCE_WEIGHTS)
    tgt_country = weighted_choice(TARGET_WEIGHTS)
    while tgt_country == src_country:
        tgt_country = weighted_choice(TARGET_WEIGHTS)

    src_cities = [c for c in CITIES_DB if c[1] == src_country]
    tgt_cities = [c for c in CITIES_DB if c[1] == tgt_country]
    src_city = random.choice(src_cities) if src_cities else random.choice(CITIES_DB)
    tgt_city = random.choice(tgt_cities) if tgt_cities else random.choice(CITIES_DB)

    attack_type = weighted_choice_list(ATTACK_TYPES_W)
    ports = PORTS_BY_ATTACK.get(attack_type, [80])

    severity_map = {
        "zero_day": random.choices(["high", "critical"], weights=[30, 70])[0],
        "ransomware": random.choices(["high", "critical"], weights=[50, 50])[0],
    }
    severity = severity_map.get(attack_type,
        random.choices(["low", "medium", "high", "critical"],
                       weights=[35, 30, 25, 10])[0])

    ip_ranges = IP_GEO_RANGES.get(src_country, IP_GEO_RANGES["US"])
    base_range = random.choice(ip_ranges)
    base_ip = int(ipaddress.ip_address(base_range[0]))
    end_ip = int(ipaddress.ip_address(base_range[1]))
    src_ip = str(ipaddress.ip_address(random.randint(base_ip, end_ip)))

    tgt_ranges = IP_GEO_RANGES.get(tgt_country, IP_GEO_RANGES["US"])
    tgt_range = random.choice(tgt_ranges)
    tgt_base = int(ipaddress.ip_address(tgt_range[0]))
    tgt_end = int(ipaddress.ip_address(tgt_range[1]))
    tgt_ip = str(ipaddress.ip_address(random.randint(tgt_base, tgt_end)))

    signatures = ATTACK_SIGNATURES.get(attack_type, ["Unknown pattern"])
    techniques = MITRE_TECHNIQUES.get(attack_type, [])
    cves = CVE_DATABASE.get(attack_type, [])

    return AttackEvent(
        id=hashlib.md5(f"{datetime.datetime.now().isoformat()}{random.random()}".encode()).hexdigest()[:12],
        timestamp=datetime.datetime.now().isoformat(),
        source_ip=src_ip,
        source_country=src_country,
        source_city=src_city[0],
        source_lat=src_city[2],
        source_lon=src_city[3],
        target_ip=tgt_ip,
        target_country=tgt_country,
        target_city=tgt_city[0],
        target_lat=tgt_city[2],
        target_lon=tgt_city[3],
        attack_type=attack_type,
        severity=severity,
        protocol=random.choice(["TCP", "UDP", "ICMP"]),
        port=random.choice(ports),
        payload_size=random.randint(64, 65535),
        signature=random.choice(signatures),
        mitre_technique=random.choice(techniques) if techniques else "",
        cve=random.choice(cves) if cves and random.random() > 0.5 else "",
    )


# ============================================================
# MAIN: DEMO OUTPUT
# ============================================================

def main():
    """Run threat analysis demo and output results."""
    print("=" * 70)
    print("  CYBERWATCH - Python Threat Intelligence Engine")
    print("  Cybersecurity Attack Analysis & IP Intelligence")
    print("=" * 70)
    print()

    analyzer = AttackPatternAnalyzer()

    # Generate and analyze 50 attack events
    print("[*] Generating simulated attack traffic...")
    print()

    enriched_events = []
    for i in range(50):
        event = generate_attack_event()
        result = analyzer.process_event(event)
        enriched_events.append(result)

        if i < 5:  # Show first 5 in detail
            print(f"  Attack #{i+1}")
            print(f"    Type:      {event.attack_type.upper()}")
            print(f"    Source:    {event.source_ip} ({event.source_city}, {event.source_country})")
            print(f"    Target:    {event.target_ip} ({event.target_city}, {event.target_country})")
            print(f"    Severity:  {event.severity.upper()}")
            print(f"    Signature: {event.signature}")
            print(f"    MITRE:     {event.mitre_technique}")
            if event.cve:
                print(f"    CVE:       {event.cve}")
            print(f"    Risk:      {result['risk_assessment']['level']} "
                  f"(score: {result['risk_assessment']['score']})")
            print(f"    Actions:   {result['recommended_actions'][0]}")
            print()

    print(f"  ... and {45} more events analyzed")
    print()

    # Generate threat report
    print("-" * 70)
    print("  THREAT REPORT")
    print("-" * 70)
    report = analyzer.generate_report(hours=1)
    print(f"  Period:          {report.period_start[:19]} → {report.period_end[:19]}")
    print(f"  Total Attacks:   {report.total_attacks}")
    print(f"  Unique Sources:  {report.unique_sources}")
    print(f"  Threat Level:    {report.threat_level}")
    print()
    print("  Attack Type Distribution:")
    for atype, count in sorted(report.attack_type_distribution.items(),
                                key=lambda x: -x[1]):
        bar = "█" * (count * 2)
        print(f"    {atype:<15} {count:>3}  {bar}")
    print()
    print("  Top Source Countries:")
    for country, count in report.top_source_countries[:5]:
        print(f"    {country:<5} {count:>3} attacks")
    print()
    print("  Severity Distribution:")
    for sev, count in sorted(report.severity_distribution.items()):
        print(f"    {sev:<10} {count:>3}")
    print()
    print("  MITRE ATT&CK Techniques Observed:")
    for tech in report.mitre_techniques[:8]:
        print(f"    • {tech}")
    print()

    # IP Intelligence lookup demo
    print("-" * 70)
    print("  IP INTELLIGENCE LOOKUP")
    print("-" * 70)
    sample_ips = list(set(e["event"]["source_ip"] for e in enriched_events[:5]))
    for ip in sample_ips[:3]:
        intel = analyzer.ip_engine.analyze_ip(ip)
        print(f"\n  IP: {intel.ip}")
        print(f"    Country:      {intel.country}")
        print(f"    ASN:          {intel.asn}")
        print(f"    ISP:          {intel.isp}")
        print(f"    Threat Score: {intel.threat_score}/100")
        print(f"    VPN: {intel.is_vpn}  TOR: {intel.is_tor}  "
              f"Proxy: {intel.is_proxy}  DC: {intel.is_datacenter}")
        print(f"    Threat Feeds: {', '.join(intel.threat_feeds) or 'None'}")
        print(f"    Attacks:      {intel.total_attacks}")

    # Save full report as JSON
    output = {
        "report": {
            "period_start": report.period_start,
            "period_end": report.period_end,
            "total_attacks": report.total_attacks,
            "unique_sources": report.unique_sources,
            "threat_level": report.threat_level,
            "attack_distribution": report.attack_type_distribution,
            "top_sources": report.top_source_countries,
            "top_targets": report.top_target_countries,
            "severity": report.severity_distribution,
            "mitre_techniques": report.mitre_techniques,
        },
        "events_sample": [e["event"] for e in enriched_events[:10]],
        "ip_intelligence_sample": [
            analyzer.ip_engine.analyze_ip(e["event"]["source_ip"]).to_dict()
            for e in enriched_events[:5]
        ],
    }

    with open("threat_report.json", "w") as f:
        json.dump(output, f, indent=2, default=str)

    print(f"\n\n  [✓] Full report saved to threat_report.json")
    print(f"  [✓] {len(enriched_events)} events processed and analyzed")
    print("=" * 70)


if __name__ == "__main__":
    main()
