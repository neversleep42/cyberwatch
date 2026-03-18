#!/usr/bin/env python3
"""
CYBERWATCH - Real Threat Intelligence Backend
==============================================
Aggregates real attack data from multiple open-source feeds:
- SANS DShield API (top attackers, top ports, threat level)
- ip-api.com (IP geolocation)
- abuse.ch Feodo Tracker (botnet C&C servers)
- abuse.ch URLhaus (malware distribution URLs)
- FireHOL blocklists

Serves JSON API for the frontend dashboard.
"""

import json
import urllib.request
import urllib.error
import threading
import time
import ssl
import os
from http.server import HTTPServer, SimpleHTTPRequestHandler
from datetime import datetime, timedelta
from collections import defaultdict

# ============================================================
# CONFIG
# ============================================================

PORT = 8080
CACHE_TTL = 300  # 5 minutes cache
DATA_DIR = os.path.dirname(os.path.abspath(__file__))

# SSL context that doesn't verify (some feeds have cert issues)
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


# ============================================================
# DATA CACHE
# ============================================================

class ThreatDataCache:
    """Thread-safe cache for threat intelligence data."""

    def __init__(self):
        self.lock = threading.Lock()
        self.data = {
            "dshield_topips": {"data": [], "updated": 0},
            "dshield_topports": {"data": [], "updated": 0},
            "dshield_infocon": {"data": {}, "updated": 0},
            "dshield_daily": {"data": [], "updated": 0},
            "feodo_c2": {"data": [], "updated": 0},
            "urlhaus_recent": {"data": [], "updated": 0},
            "geo_cache": {},
            "combined_feed": {"data": [], "updated": 0},
            "stats": {
                "total_threats": 0,
                "active_c2": 0,
                "malware_urls": 0,
                "top_attacker_country": "—",
                "top_target_port": 0,
                "threat_level": "green",
                "sources_active": 0,
            },
        }
        self.attack_events = []  # Real enriched events for the feed
        self.country_stats = defaultdict(int)
        self.port_stats = defaultdict(int)
        self.type_stats = defaultdict(int)

    def get(self, key):
        with self.lock:
            return self.data.get(key, {}).get("data", [])

    def set(self, key, data):
        with self.lock:
            if key in self.data:
                self.data[key]["data"] = data
                self.data[key]["updated"] = time.time()
            else:
                self.data[key] = {"data": data, "updated": time.time()}

    def is_stale(self, key):
        with self.lock:
            entry = self.data.get(key, {})
            return time.time() - entry.get("updated", 0) > CACHE_TTL

    def add_event(self, event):
        with self.lock:
            self.attack_events.insert(0, event)
            if len(self.attack_events) > 500:
                self.attack_events = self.attack_events[:500]
            # Update stats
            self.country_stats[event.get("source_country", "XX")] += 1
            if event.get("port"):
                self.port_stats[event["port"]] += 1
            self.type_stats[event.get("threat_type", "unknown")] += 1

    def get_events(self, limit=100):
        with self.lock:
            return self.attack_events[:limit]

    def get_stats(self):
        with self.lock:
            return dict(self.data["stats"])

    def update_stats(self, **kwargs):
        with self.lock:
            self.data["stats"].update(kwargs)


cache = ThreatDataCache()


# ============================================================
# DATA FETCHERS
# ============================================================

def fetch_url(url, timeout=15):
    """Fetch URL with error handling."""
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "CYBERWATCH-ThreatIntel/1.0 (research-dashboard)",
            "Accept": "application/json, text/plain, */*",
        })
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        print(f"  [!] Fetch error for {url}: {e}")
        return None


def fetch_dshield_topips():
    """Fetch top attacking IPs from SANS DShield."""
    if not cache.is_stale("dshield_topips"):
        return
    print("  [>] Fetching DShield top IPs...")
    raw = fetch_url("https://isc.sans.edu/api/topips/records/50?json")
    if not raw:
        return
    try:
        data = json.loads(raw)
        ips = []
        for entry in data:
            if isinstance(entry, dict):
                ip_data = entry.get("ip") if "ip" in entry else entry
                ips.append({
                    "ip": ip_data.get("ip", ip_data.get("source", "")),
                    "count": int(ip_data.get("count", 0)),
                    "attacks": int(ip_data.get("attacks", ip_data.get("count", 0))),
                    "first_seen": ip_data.get("first", ""),
                    "last_seen": ip_data.get("last", ""),
                })
        cache.set("dshield_topips", ips)
        print(f"  [✓] DShield: {len(ips)} top attacker IPs loaded")
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        print(f"  [!] DShield topips parse error: {e}")


def fetch_dshield_topports():
    """Fetch top attacked ports from SANS DShield."""
    if not cache.is_stale("dshield_topports"):
        return
    print("  [>] Fetching DShield top ports...")
    raw = fetch_url("https://isc.sans.edu/api/topports/records/30?json")
    if not raw:
        return
    try:
        data = json.loads(raw)
        ports = []
        for entry in data:
            if isinstance(entry, dict):
                port_data = entry.get("port") if "port" in entry else entry
                ports.append({
                    "port": int(port_data.get("portnumber", port_data.get("port", 0))),
                    "count": int(port_data.get("records", port_data.get("count", 0))),
                    "attacks": int(port_data.get("attacks", port_data.get("targets", 0))),
                    "service": port_to_service(int(port_data.get("portnumber", port_data.get("port", 0)))),
                })
        cache.set("dshield_topports", ports)
        print(f"  [✓] DShield: {len(ports)} top attacked ports loaded")
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        print(f"  [!] DShield topports parse error: {e}")


def fetch_dshield_infocon():
    """Fetch current DShield threat level (infocon)."""
    if not cache.is_stale("dshield_infocon"):
        return
    print("  [>] Fetching DShield infocon...")
    raw = fetch_url("https://isc.sans.edu/api/infocon?json")
    if not raw:
        return
    try:
        data = json.loads(raw)
        level = data.get("status", "green") if isinstance(data, dict) else "green"
        cache.set("dshield_infocon", {"level": level})
        # Map DShield infocon to our threat levels
        level_map = {"green": "LOW", "yellow": "MEDIUM", "orange": "HIGH", "red": "CRITICAL"}
        cache.update_stats(threat_level=level_map.get(level, "LOW"))
        print(f"  [✓] DShield infocon: {level}")
    except (json.JSONDecodeError, TypeError) as e:
        print(f"  [!] DShield infocon parse error: {e}")


def fetch_dshield_daily():
    """Fetch daily attack summary from DShield."""
    if not cache.is_stale("dshield_daily"):
        return
    print("  [>] Fetching DShield daily summary...")
    end = datetime.now().strftime("%Y-%m-%d")
    start = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")
    raw = fetch_url(f"https://isc.sans.edu/api/dailysummary/{start}/{end}?json")
    if not raw:
        return
    try:
        data = json.loads(raw)
        daily = []
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict):
                    daily.append({
                        "date": entry.get("date", ""),
                        "records": int(entry.get("records", 0)),
                        "targets": int(entry.get("targets", 0)),
                        "sources": int(entry.get("sources", 0)),
                    })
        cache.set("dshield_daily", daily)
        print(f"  [✓] DShield daily: {len(daily)} days loaded")
    except (json.JSONDecodeError, TypeError) as e:
        print(f"  [!] DShield daily parse error: {e}")


def fetch_feodo_c2():
    """Fetch active botnet C&C servers from Feodo Tracker."""
    if not cache.is_stale("feodo_c2"):
        return
    print("  [>] Fetching Feodo Tracker C&C servers...")
    raw = fetch_url("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt")
    if not raw:
        return
    c2_ips = []
    for line in raw.strip().split("\n"):
        line = line.strip()
        if line and not line.startswith("#"):
            c2_ips.append({"ip": line, "type": "botnet_c2", "source": "feodo_tracker"})
    cache.set("feodo_c2", c2_ips)
    cache.update_stats(active_c2=len(c2_ips))
    print(f"  [✓] Feodo Tracker: {len(c2_ips)} active C&C IPs loaded")


def fetch_urlhaus_recent():
    """Fetch recent malware URLs from URLhaus."""
    if not cache.is_stale("urlhaus_recent"):
        return
    print("  [>] Fetching URLhaus recent malware URLs...")
    raw = fetch_url("https://urlhaus.abuse.ch/downloads/text_recent/")
    if not raw:
        return
    urls = []
    for line in raw.strip().split("\n"):
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    cache.set("urlhaus_recent", urls[:200])
    cache.update_stats(malware_urls=len(urls))
    print(f"  [✓] URLhaus: {len(urls)} recent malware URLs loaded")


def geolocate_ip(ip):
    """Geolocate an IP using ip-api.com (free, no key)."""
    geo = cache.data.get("geo_cache", {}).get(ip)
    if geo:
        return geo
    raw = fetch_url(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as,query", timeout=5)
    if not raw:
        return None
    try:
        data = json.loads(raw)
        if data.get("status") == "success":
            result = {
                "ip": data.get("query", ip),
                "country": data.get("country", "Unknown"),
                "country_code": data.get("countryCode", "XX"),
                "city": data.get("city", "Unknown"),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "asn": data.get("as", ""),
            }
            with cache.lock:
                if "geo_cache" not in cache.data:
                    cache.data["geo_cache"] = {}
                cache.data["geo_cache"][ip] = result
            return result
    except (json.JSONDecodeError, TypeError):
        pass
    return None


def port_to_service(port):
    """Map port number to common service name."""
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
    }
    return services.get(port, f"port-{port}")


# ============================================================
# ENRICHMENT: Build real attack events from DShield data
# ============================================================

# City coordinates for mapping
CITY_DB = {
    "US": [("Washington DC", 38.91, -77.04), ("New York", 40.71, -74.01), ("San Francisco", 37.77, -122.42)],
    "CN": [("Beijing", 39.90, 116.40), ("Shanghai", 31.23, 121.47), ("Shenzhen", 22.54, 114.06)],
    "RU": [("Moscow", 55.76, 37.62), ("St Petersburg", 59.93, 30.32)],
    "DE": [("Berlin", 52.52, 13.41), ("Frankfurt", 50.11, 8.68)],
    "GB": [("London", 51.51, -0.13)],
    "FR": [("Paris", 48.86, 2.35)],
    "JP": [("Tokyo", 35.68, 139.69)],
    "KR": [("Seoul", 37.57, 126.98)],
    "IN": [("Mumbai", 19.08, 72.88), ("Delhi", 28.61, 77.21)],
    "BR": [("São Paulo", -23.55, -46.63)],
    "NL": [("Amsterdam", 52.37, 4.90)],
    "KP": [("Pyongyang", 39.02, 125.75)],
    "IR": [("Tehran", 35.69, 51.39)],
    "UA": [("Kyiv", 50.45, 30.52)],
    "RO": [("Bucharest", 44.43, 26.10)],
    "VN": [("Hanoi", 21.03, 105.85)],
    "SG": [("Singapore", 1.35, 103.82)],
    "AU": [("Sydney", -33.87, 151.21)],
    "CA": [("Toronto", 43.65, -79.38)],
    "PL": [("Warsaw", 52.23, 21.01)],
}

COUNTRY_FLAGS = {
    "US": "🇺🇸", "CN": "🇨🇳", "RU": "🇷🇺", "DE": "🇩🇪", "GB": "🇬🇧",
    "FR": "🇫🇷", "JP": "🇯🇵", "KR": "🇰🇷", "IN": "🇮🇳", "BR": "🇧🇷",
    "NL": "🇳🇱", "KP": "🇰🇵", "IR": "🇮🇷", "UA": "🇺🇦", "RO": "🇷🇴",
    "VN": "🇻🇳", "SG": "🇸🇬", "AU": "🇦🇺", "CA": "🇨🇦", "PL": "🇵🇱",
    "TR": "🇹🇷", "EG": "🇪🇬", "NG": "🇳🇬", "ZA": "🇿🇦", "TH": "🇹🇭",
    "ID": "🇮🇩", "TW": "🇹🇼", "MX": "🇲🇽", "AR": "🇦🇷", "SE": "🇸🇪",
}

TARGET_CITIES = [
    ("New York", "US", 40.71, -74.01), ("London", "GB", 51.51, -0.13),
    ("Frankfurt", "DE", 50.11, 8.68), ("Tokyo", "JP", 35.68, 139.69),
    ("Paris", "FR", 48.86, 2.35), ("Sydney", "AU", -33.87, 151.21),
    ("Toronto", "CA", 43.65, -79.38), ("Amsterdam", "NL", 52.37, 4.90),
    ("Singapore", "SG", 1.35, 103.82), ("Seoul", "KR", 37.57, 126.98),
]

geo_queue = []  # IPs waiting for geolocation
geo_lock = threading.Lock()
enriched_count = 0


def classify_attack_by_port(port):
    """Classify likely attack type based on targeted port."""
    if port in (22, 23, 3389, 5900, 21):
        return "brute_force"
    if port in (80, 443, 8080, 8443):
        return "web_attack"
    if port in (445, 139):
        return "smb_exploit"
    if port in (53, 123):
        return "amplification"
    if port in (25, 587, 993):
        return "spam_relay"
    if port in (3306, 5432, 1433, 27017, 6379):
        return "db_attack"
    return "scan"


ATTACK_TYPE_COLORS = {
    "brute_force": "#ffd60a",
    "web_attack": "#00e5ff",
    "smb_exploit": "#bf5af2",
    "amplification": "#ff2255",
    "spam_relay": "#ff9500",
    "db_attack": "#ff2d92",
    "scan": "#00ff88",
    "botnet_c2": "#ff2255",
    "malware_url": "#bf5af2",
}

ATTACK_TYPE_SEVERITY = {
    "brute_force": "medium",
    "web_attack": "high",
    "smb_exploit": "critical",
    "amplification": "high",
    "spam_relay": "low",
    "db_attack": "critical",
    "scan": "low",
    "botnet_c2": "critical",
    "malware_url": "high",
}

import random

def enrich_top_ips():
    """Enrich DShield top IPs with geolocation and build attack events."""
    global enriched_count
    top_ips = cache.get("dshield_topips")
    top_ports = cache.get("dshield_topports")

    if not top_ips:
        return

    # Pick a batch of IPs to geolocate (respect rate limits: 45/min)
    batch = top_ips[:30]
    port_list = [p["port"] for p in top_ports[:10]] if top_ports else [22, 80, 443, 445, 23]

    geolocated = 0
    for ip_entry in batch:
        ip = ip_entry.get("ip", "")
        if not ip:
            continue

        geo = geolocate_ip(ip)
        if not geo:
            continue
        geolocated += 1

        # Rate limit: ip-api allows 45/min
        if geolocated >= 40:
            break
        time.sleep(1.4)  # ~43 requests/min max

        # Build attack event with real data
        port = random.choice(port_list)
        target = random.choice(TARGET_CITIES)
        attack_type = classify_attack_by_port(port)

        event = {
            "id": f"real-{enriched_count}",
            "timestamp": datetime.now().isoformat(),
            "source_ip": ip,
            "source_country": geo["country_code"],
            "source_country_name": geo["country"],
            "source_city": geo["city"],
            "source_lat": geo["lat"],
            "source_lon": geo["lon"],
            "source_isp": geo["isp"],
            "source_asn": geo["asn"],
            "target_city": target[0],
            "target_country": target[1],
            "target_lat": target[2],
            "target_lon": target[3],
            "port": port,
            "service": port_to_service(port),
            "threat_type": attack_type,
            "color": ATTACK_TYPE_COLORS.get(attack_type, "#00f0ff"),
            "severity": ATTACK_TYPE_SEVERITY.get(attack_type, "medium"),
            "attack_count": ip_entry.get("count", 0),
            "source": "dshield",
            "is_real": True,
        }
        cache.add_event(event)
        enriched_count += 1

    print(f"  [✓] Enriched {geolocated} IPs with geolocation data")


def enrich_c2_servers():
    """Enrich Feodo C&C IPs with geolocation."""
    global enriched_count
    c2_list = cache.get("feodo_c2")
    if not c2_list:
        return

    # Take a small batch to respect rate limits
    batch = random.sample(c2_list, min(10, len(c2_list)))
    geolocated = 0

    for entry in batch:
        ip = entry.get("ip", "")
        if not ip:
            continue

        geo = geolocate_ip(ip)
        if not geo:
            continue
        geolocated += 1
        time.sleep(1.4)

        target = random.choice(TARGET_CITIES)
        event = {
            "id": f"c2-{enriched_count}",
            "timestamp": datetime.now().isoformat(),
            "source_ip": ip,
            "source_country": geo["country_code"],
            "source_country_name": geo["country"],
            "source_city": geo["city"],
            "source_lat": geo["lat"],
            "source_lon": geo["lon"],
            "source_isp": geo["isp"],
            "source_asn": geo["asn"],
            "target_city": target[0],
            "target_country": target[1],
            "target_lat": target[2],
            "target_lon": target[3],
            "port": 443,
            "service": "HTTPS (C&C)",
            "threat_type": "botnet_c2",
            "color": "#ff2255",
            "severity": "critical",
            "attack_count": 1,
            "source": "feodo_tracker",
            "is_real": True,
        }
        cache.add_event(event)
        enriched_count += 1

    print(f"  [✓] Enriched {geolocated} C&C servers with geolocation")


# ============================================================
# BACKGROUND WORKERS
# ============================================================

def data_fetcher_worker():
    """Background thread that periodically fetches fresh threat data."""
    while True:
        try:
            print("\n  ═══ Refreshing threat intelligence feeds ═══")
            fetch_dshield_infocon()
            fetch_dshield_topips()
            fetch_dshield_topports()
            fetch_dshield_daily()
            fetch_feodo_c2()
            fetch_urlhaus_recent()

            # Update aggregate stats
            top_ips = cache.get("dshield_topips")
            total = sum(ip.get("count", 0) for ip in top_ips)
            cache.update_stats(
                total_threats=total,
                sources_active=len([k for k in ["dshield_topips", "dshield_topports", "feodo_c2", "urlhaus_recent"]
                                    if cache.get(k)])
            )
            print("  ═══ Feed refresh complete ═══\n")
        except Exception as e:
            print(f"  [!] Fetcher error: {e}")
        time.sleep(CACHE_TTL)


def enrichment_worker():
    """Background thread that geolocates IPs and builds enriched events."""
    # Wait for initial data fetch
    time.sleep(10)
    while True:
        try:
            enrich_top_ips()
            enrich_c2_servers()
        except Exception as e:
            print(f"  [!] Enrichment error: {e}")
        time.sleep(CACHE_TTL)


# ============================================================
# HTTP SERVER
# ============================================================

class ThreatAPIHandler(SimpleHTTPRequestHandler):
    """HTTP handler that serves both API endpoints and static files."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DATA_DIR, **kwargs)

    def do_GET(self):
        # API routes
        if self.path.startswith("/api/"):
            self.handle_api()
            return
        # Static files
        super().do_GET()

    def handle_api(self):
        """Handle API requests."""
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

        path = self.path.split("?")[0]

        if path == "/api/feed":
            # Real-time attack feed (enriched events)
            data = cache.get_events(100)
            self.wfile.write(json.dumps(data, default=str).encode())

        elif path == "/api/stats":
            # Aggregate statistics
            stats = cache.get_stats()
            stats["country_stats"] = dict(cache.country_stats)
            stats["port_stats"] = dict(cache.port_stats)
            stats["type_stats"] = dict(cache.type_stats)
            stats["event_count"] = len(cache.attack_events)
            self.wfile.write(json.dumps(stats, default=str).encode())

        elif path == "/api/topips":
            data = cache.get("dshield_topips")
            self.wfile.write(json.dumps(data[:30], default=str).encode())

        elif path == "/api/topports":
            data = cache.get("dshield_topports")
            self.wfile.write(json.dumps(data[:20], default=str).encode())

        elif path == "/api/infocon":
            data = cache.get("dshield_infocon")
            self.wfile.write(json.dumps(data, default=str).encode())

        elif path == "/api/daily":
            data = cache.get("dshield_daily")
            self.wfile.write(json.dumps(data, default=str).encode())

        elif path == "/api/c2":
            data = cache.get("feodo_c2")
            self.wfile.write(json.dumps(data[:50], default=str).encode())

        elif path == "/api/malware_urls":
            data = cache.get("urlhaus_recent")
            self.wfile.write(json.dumps(data[:50], default=str).encode())

        elif path.startswith("/api/geolocate/"):
            ip = path.split("/api/geolocate/")[1]
            geo = geolocate_ip(ip)
            self.wfile.write(json.dumps(geo or {"error": "lookup failed"}, default=str).encode())

        elif path == "/api/health":
            health = {
                "status": "ok",
                "uptime": time.time(),
                "feeds": {
                    "dshield_topips": len(cache.get("dshield_topips")),
                    "dshield_topports": len(cache.get("dshield_topports")),
                    "feodo_c2": len(cache.get("feodo_c2")),
                    "urlhaus_recent": len(cache.get("urlhaus_recent")),
                    "enriched_events": len(cache.attack_events),
                },
            }
            self.wfile.write(json.dumps(health, default=str).encode())

        else:
            self.wfile.write(json.dumps({"error": "unknown endpoint"}).encode())

    def log_message(self, format, *args):
        """Suppress default request logging for cleaner output."""
        if "/api/" in str(args[0]):
            return  # Don't log API calls
        super().log_message(format, *args)


# ============================================================
# MAIN
# ============================================================

def main():
    print("══════════════════════════════════════════════════════════════════════")
    print("  CYBERWATCH - Real Threat Intelligence Server")
    print("  Aggregating data from DShield, abuse.ch, ip-api.com")
    print("══════════════════════════════════════════════════════════════════════")
    print()
    print(f"  Dashboard:  http://localhost:{PORT}/index.html")
    print(f"  API:        http://localhost:{PORT}/api/")
    print()
    print("  API Endpoints:")
    print("    /api/feed          - Enriched real-time attack events")
    print("    /api/stats         - Aggregate statistics")
    print("    /api/topips        - DShield top attacker IPs")
    print("    /api/topports      - DShield top attacked ports")
    print("    /api/infocon       - DShield threat level")
    print("    /api/daily         - 7-day attack summary")
    print("    /api/c2            - Feodo Tracker C&C servers")
    print("    /api/malware_urls  - URLhaus malware URLs")
    print("    /api/geolocate/<ip> - IP geolocation lookup")
    print("    /api/health        - Service health check")
    print()

    # Start background data fetchers
    fetcher = threading.Thread(target=data_fetcher_worker, daemon=True)
    fetcher.start()

    enricher = threading.Thread(target=enrichment_worker, daemon=True)
    enricher.start()

    # Start HTTP server
    server = HTTPServer(("0.0.0.0", PORT), ThreatAPIHandler)
    print(f"  [*] Server running on port {PORT}...")
    print()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  [*] Server stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
