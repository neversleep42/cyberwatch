//! CYBERWATCH - Rust High-Performance Attack Analyzer
//! ==================================================
//! Module d'analyse haute performance pour le traitement
//! des logs de sécurité et la détection de patterns d'attaque.
//!
//! Fonctionnalités:
//! - Parsing ultra-rapide des logs réseau
//! - Détection de patterns d'attaque par analyse statistique
//! - Classification des menaces par machine learning simplifié
//! - Corrélation d'événements en temps réel
//! - Analyse de flux réseau et détection d'anomalies

use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================
// DATA STRUCTURES
// ============================================================

/// Type d'attaque cyber détecté
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AttackType {
    DDoS,
    Ransomware,
    Phishing,
    SqlInjection,
    BruteForce,
    ZeroDay,
    ManInTheMiddle,
    PortScan,
    Unknown,
}

impl fmt::Display for AttackType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AttackType::DDoS => write!(f, "DDoS"),
            AttackType::Ransomware => write!(f, "Ransomware"),
            AttackType::Phishing => write!(f, "Phishing"),
            AttackType::SqlInjection => write!(f, "SQL Injection"),
            AttackType::BruteForce => write!(f, "Brute Force"),
            AttackType::ZeroDay => write!(f, "Zero-Day Exploit"),
            AttackType::ManInTheMiddle => write!(f, "Man-in-the-Middle"),
            AttackType::PortScan => write!(f, "Port Scan"),
            AttackType::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Niveau de sévérité
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Événement réseau brut à analyser
#[derive(Debug, Clone)]
struct NetworkEvent {
    timestamp: u64,
    source_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    source_port: u16,
    dest_port: u16,
    protocol: Protocol,
    payload_size: u32,
    flags: TcpFlags,
    payload_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
enum Protocol {
    TCP,
    UDP,
    ICMP,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Protocol::TCP => write!(f, "TCP"),
            Protocol::UDP => write!(f, "UDP"),
            Protocol::ICMP => write!(f, "ICMP"),
        }
    }
}

#[derive(Debug, Clone)]
struct TcpFlags {
    syn: bool,
    ack: bool,
    fin: bool,
    rst: bool,
    psh: bool,
}

/// Résultat d'analyse d'un événement
#[derive(Debug)]
struct AnalysisResult {
    event_id: u64,
    source_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    attack_type: AttackType,
    severity: Severity,
    confidence: f64,
    signatures_matched: Vec<String>,
    mitre_techniques: Vec<String>,
    recommended_action: String,
    threat_score: u32,
}

/// Profil de menace d'une adresse IP
#[derive(Debug)]
struct ThreatProfile {
    ip: Ipv4Addr,
    total_events: u64,
    attack_types: HashMap<AttackType, u64>,
    first_seen: u64,
    last_seen: u64,
    threat_score: u32,
    ports_targeted: Vec<u16>,
    is_known_malicious: bool,
    country: String,
}

/// Rapport d'analyse global
#[derive(Debug)]
struct ThreatReport {
    total_events_processed: u64,
    total_attacks_detected: u64,
    attack_distribution: HashMap<AttackType, u64>,
    severity_distribution: HashMap<Severity, u64>,
    top_attackers: Vec<(Ipv4Addr, u64)>,
    top_targets: Vec<(Ipv4Addr, u64)>,
    threat_level: String,
    anomalies_detected: u64,
    processing_time_ms: u64,
}

// ============================================================
// ATTACK DETECTION ENGINE
// ============================================================

/// Signatures connues pour la détection d'attaques
struct SignatureDatabase {
    sql_patterns: Vec<Vec<u8>>,
    ransomware_extensions: Vec<Vec<u8>>,
    phishing_indicators: Vec<Vec<u8>>,
    c2_patterns: Vec<Vec<u8>>,
}

impl SignatureDatabase {
    fn new() -> Self {
        Self {
            sql_patterns: vec![
                b"UNION SELECT".to_vec(),
                b"OR 1=1".to_vec(),
                b"DROP TABLE".to_vec(),
                b"'; DELETE".to_vec(),
                b"WAITFOR DELAY".to_vec(),
                b"xp_cmdshell".to_vec(),
                b"information_schema".to_vec(),
                b"LOAD_FILE".to_vec(),
            ],
            ransomware_extensions: vec![
                b".encrypted".to_vec(),
                b".locked".to_vec(),
                b".crypto".to_vec(),
                b"DECRYPT_INSTRUCTIONS".to_vec(),
                b"YOUR_FILES".to_vec(),
            ],
            phishing_indicators: vec![
                b"password-reset".to_vec(),
                b"verify-account".to_vec(),
                b"suspended-account".to_vec(),
                b"urgent-action".to_vec(),
                b"confirm-identity".to_vec(),
            ],
            c2_patterns: vec![
                b"beacon".to_vec(),
                b"callback".to_vec(),
                b"heartbeat".to_vec(),
                b"exfil".to_vec(),
            ],
        }
    }

    fn match_payload(&self, payload: &[u8]) -> Vec<(AttackType, String)> {
        let mut matches = Vec::new();

        for pattern in &self.sql_patterns {
            if contains_pattern(payload, pattern) {
                matches.push((
                    AttackType::SqlInjection,
                    format!("SQL pattern: {}", String::from_utf8_lossy(pattern)),
                ));
            }
        }

        for pattern in &self.ransomware_extensions {
            if contains_pattern(payload, pattern) {
                matches.push((
                    AttackType::Ransomware,
                    format!("Ransomware indicator: {}", String::from_utf8_lossy(pattern)),
                ));
            }
        }

        for pattern in &self.phishing_indicators {
            if contains_pattern(payload, pattern) {
                matches.push((
                    AttackType::Phishing,
                    format!("Phishing indicator: {}", String::from_utf8_lossy(pattern)),
                ));
            }
        }

        for pattern in &self.c2_patterns {
            if contains_pattern(payload, pattern) {
                matches.push((
                    AttackType::Ransomware,
                    format!("C2 pattern: {}", String::from_utf8_lossy(pattern)),
                ));
            }
        }

        matches
    }
}

fn contains_pattern(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ============================================================
// ANOMALY DETECTION
// ============================================================

/// Détecteur d'anomalies basé sur l'analyse statistique
struct AnomalyDetector {
    /// Baseline de trafic par IP source (paquets/seconde)
    baselines: HashMap<Ipv4Addr, TrafficBaseline>,
    /// Seuil de déviation pour détecter une anomalie (en écarts-types)
    threshold: f64,
}

struct TrafficBaseline {
    mean_rate: f64,
    std_dev: f64,
    mean_payload_size: f64,
    common_ports: Vec<u16>,
    samples: Vec<f64>,
}

impl AnomalyDetector {
    fn new(threshold: f64) -> Self {
        Self {
            baselines: HashMap::new(),
            threshold,
        }
    }

    fn update_baseline(&mut self, ip: Ipv4Addr, rate: f64, payload_size: f64, port: u16) {
        let baseline = self.baselines.entry(ip).or_insert(TrafficBaseline {
            mean_rate: rate,
            std_dev: 0.0,
            mean_payload_size: payload_size,
            common_ports: Vec::new(),
            samples: Vec::new(),
        });

        baseline.samples.push(rate);
        if baseline.samples.len() > 100 {
            baseline.samples.remove(0);
        }

        let n = baseline.samples.len() as f64;
        baseline.mean_rate = baseline.samples.iter().sum::<f64>() / n;
        baseline.std_dev = (baseline
            .samples
            .iter()
            .map(|x| (x - baseline.mean_rate).powi(2))
            .sum::<f64>()
            / n)
            .sqrt();

        // Running average for payload size
        baseline.mean_payload_size =
            baseline.mean_payload_size * 0.95 + payload_size * 0.05;

        if !baseline.common_ports.contains(&port) && baseline.common_ports.len() < 20 {
            baseline.common_ports.push(port);
        }
    }

    fn is_anomalous(&self, ip: &Ipv4Addr, current_rate: f64) -> Option<f64> {
        if let Some(baseline) = self.baselines.get(ip) {
            if baseline.std_dev > 0.0 {
                let z_score = (current_rate - baseline.mean_rate) / baseline.std_dev;
                if z_score > self.threshold {
                    return Some(z_score);
                }
            }
        }
        None
    }
}

// ============================================================
// CORRELATION ENGINE
// ============================================================

/// Moteur de corrélation d'événements pour détecter les attaques multi-étapes
struct CorrelationEngine {
    /// Fenêtre temporelle pour la corrélation (en secondes)
    time_window: u64,
    /// Événements récents indexés par IP source
    recent_events: HashMap<Ipv4Addr, Vec<CorrelationEvent>>,
    /// Chaînes d'attaque détectées
    attack_chains: Vec<AttackChain>,
}

#[derive(Debug, Clone)]
struct CorrelationEvent {
    timestamp: u64,
    attack_type: AttackType,
    dest_port: u16,
    severity: Severity,
}

#[derive(Debug)]
struct AttackChain {
    source_ip: Ipv4Addr,
    stages: Vec<AttackStage>,
    overall_severity: Severity,
    description: String,
}

#[derive(Debug)]
struct AttackStage {
    attack_type: AttackType,
    timestamp: u64,
    description: String,
}

impl CorrelationEngine {
    fn new(time_window: u64) -> Self {
        Self {
            time_window,
            recent_events: HashMap::new(),
            attack_chains: Vec::new(),
        }
    }

    fn add_event(
        &mut self,
        ip: Ipv4Addr,
        timestamp: u64,
        attack_type: AttackType,
        dest_port: u16,
        severity: Severity,
    ) {
        let tw = self.time_window;
        let events = self.recent_events.entry(ip).or_default();

        // Purge old events
        events.retain(|e| timestamp.saturating_sub(e.timestamp) < tw);

        events.push(CorrelationEvent {
            timestamp,
            attack_type,
            dest_port,
            severity,
        });

        // Check for attack chains
        self.detect_chains(ip, timestamp);
    }

    fn detect_chains(&mut self, ip: Ipv4Addr, _current_time: u64) {
        if let Some(events) = self.recent_events.get(&ip) {
            let types: Vec<&AttackType> = events.iter().map(|e| &e.attack_type).collect();

            // Pattern: Port Scan → Brute Force → Lateral Movement
            if types.contains(&&AttackType::PortScan)
                && types.contains(&&AttackType::BruteForce)
            {
                let chain = AttackChain {
                    source_ip: ip,
                    stages: vec![
                        AttackStage {
                            attack_type: AttackType::PortScan,
                            timestamp: events[0].timestamp,
                            description: "Reconnaissance: port scanning".into(),
                        },
                        AttackStage {
                            attack_type: AttackType::BruteForce,
                            timestamp: events.last().unwrap().timestamp,
                            description: "Credential access: brute force".into(),
                        },
                    ],
                    overall_severity: Severity::High,
                    description: "Multi-stage intrusion attempt: recon → credential access"
                        .into(),
                };
                self.attack_chains.push(chain);
            }

            // Pattern: Phishing → Ransomware
            if types.contains(&&AttackType::Phishing)
                && types.contains(&&AttackType::Ransomware)
            {
                let chain = AttackChain {
                    source_ip: ip,
                    stages: vec![
                        AttackStage {
                            attack_type: AttackType::Phishing,
                            timestamp: events[0].timestamp,
                            description: "Initial access: phishing email".into(),
                        },
                        AttackStage {
                            attack_type: AttackType::Ransomware,
                            timestamp: events.last().unwrap().timestamp,
                            description: "Impact: ransomware deployment".into(),
                        },
                    ],
                    overall_severity: Severity::Critical,
                    description: "Ransomware kill chain: phishing → encryption".into(),
                };
                self.attack_chains.push(chain);
            }

            // Pattern: SQLi → Data Exfiltration
            if types.contains(&&AttackType::SqlInjection) && events.len() >= 3 {
                let chain = AttackChain {
                    source_ip: ip,
                    stages: vec![
                        AttackStage {
                            attack_type: AttackType::SqlInjection,
                            timestamp: events[0].timestamp,
                            description: "Exploitation: SQL injection".into(),
                        },
                        AttackStage {
                            attack_type: AttackType::Unknown,
                            timestamp: events.last().unwrap().timestamp,
                            description: "Exfiltration: data extraction suspected".into(),
                        },
                    ],
                    overall_severity: Severity::Critical,
                    description: "Data breach chain: SQLi → exfiltration".into(),
                };
                self.attack_chains.push(chain);
            }
        }
    }
}

// ============================================================
// MAIN ANALYZER
// ============================================================

struct CyberAnalyzer {
    signatures: SignatureDatabase,
    anomaly_detector: AnomalyDetector,
    correlation_engine: CorrelationEngine,
    ip_profiles: HashMap<Ipv4Addr, ThreatProfile>,
    event_counter: u64,
    attack_counter: u64,
    attack_stats: HashMap<AttackType, u64>,
    severity_stats: HashMap<Severity, u64>,
    source_stats: HashMap<Ipv4Addr, u64>,
    target_stats: HashMap<Ipv4Addr, u64>,
}

impl CyberAnalyzer {
    fn new() -> Self {
        Self {
            signatures: SignatureDatabase::new(),
            anomaly_detector: AnomalyDetector::new(2.5),
            correlation_engine: CorrelationEngine::new(300),
            ip_profiles: HashMap::new(),
            event_counter: 0,
            attack_counter: 0,
            attack_stats: HashMap::new(),
            severity_stats: HashMap::new(),
            source_stats: HashMap::new(),
            target_stats: HashMap::new(),
        }
    }

    fn analyze_event(&mut self, event: &NetworkEvent) -> AnalysisResult {
        self.event_counter += 1;

        // 1. Signature-based detection
        let sig_matches = self.signatures.match_payload(&event.payload_signature);

        // 2. Behavioral analysis
        let attack_type = if !sig_matches.is_empty() {
            sig_matches[0].0.clone()
        } else {
            self.classify_by_behavior(event)
        };

        // 3. Anomaly detection
        let anomaly_score = self
            .anomaly_detector
            .is_anomalous(&event.source_ip, event.payload_size as f64);

        // 4. Determine severity
        let severity = self.calculate_severity(&attack_type, event, anomaly_score);

        // 5. Calculate threat score
        let confidence = if sig_matches.is_empty() { 0.6 } else { 0.95 };
        let threat_score = self.calculate_threat_score(&attack_type, &severity, confidence);

        // 6. Get MITRE techniques
        let mitre = get_mitre_techniques(&attack_type);

        // 7. Recommended action
        let action = get_recommended_action(&attack_type, &severity);

        // Update statistics
        if attack_type != AttackType::Unknown {
            self.attack_counter += 1;
        }
        *self.attack_stats.entry(attack_type.clone()).or_insert(0) += 1;
        *self.severity_stats.entry(severity.clone()).or_insert(0) += 1;
        *self.source_stats.entry(event.source_ip).or_insert(0) += 1;
        *self.target_stats.entry(event.dest_ip).or_insert(0) += 1;

        // Update anomaly baseline
        self.anomaly_detector.update_baseline(
            event.source_ip,
            event.payload_size as f64,
            event.payload_size as f64,
            event.dest_port,
        );

        // Update correlation engine
        self.correlation_engine.add_event(
            event.source_ip,
            event.timestamp,
            attack_type.clone(),
            event.dest_port,
            severity.clone(),
        );

        // Update IP profile
        let profile = self
            .ip_profiles
            .entry(event.source_ip)
            .or_insert(ThreatProfile {
                ip: event.source_ip,
                total_events: 0,
                attack_types: HashMap::new(),
                first_seen: event.timestamp,
                last_seen: event.timestamp,
                threat_score: 0,
                ports_targeted: Vec::new(),
                is_known_malicious: false,
                country: ip_to_country(event.source_ip),
            });
        profile.total_events += 1;
        profile.last_seen = event.timestamp;
        *profile.attack_types.entry(attack_type.clone()).or_insert(0) += 1;
        profile.threat_score = threat_score;
        if !profile.ports_targeted.contains(&event.dest_port) {
            profile.ports_targeted.push(event.dest_port);
        }

        let signatures_matched = sig_matches.iter().map(|(_, s)| s.clone()).collect();

        AnalysisResult {
            event_id: self.event_counter,
            source_ip: event.source_ip,
            dest_ip: event.dest_ip,
            attack_type,
            severity,
            confidence,
            signatures_matched,
            mitre_techniques: mitre,
            recommended_action: action,
            threat_score,
        }
    }

    fn classify_by_behavior(&self, event: &NetworkEvent) -> AttackType {
        // SYN flood detection (DDoS)
        if event.flags.syn && !event.flags.ack && event.payload_size < 100 {
            return AttackType::DDoS;
        }

        // Port scan detection
        if event.flags.syn && !event.flags.ack {
            if let Some(profile) = self.ip_profiles.get(&event.source_ip) {
                if profile.ports_targeted.len() > 10 {
                    return AttackType::PortScan;
                }
            }
        }

        // Brute force detection (many connections to auth ports)
        let auth_ports = [22, 23, 3389, 21, 5900];
        if auth_ports.contains(&event.dest_port) {
            if let Some(profile) = self.ip_profiles.get(&event.source_ip) {
                if profile.total_events > 20 {
                    return AttackType::BruteForce;
                }
            }
        }

        // Large payload to web ports might be SQLi
        if (event.dest_port == 80 || event.dest_port == 443) && event.payload_size > 2000 {
            return AttackType::SqlInjection;
        }

        // UDP amplification (DDoS)
        if event.protocol == Protocol::UDP && event.payload_size > 10000 {
            return AttackType::DDoS;
        }

        // MitM indicators (ARP-like on unusual ports)
        if event.dest_port == 53 && event.flags.psh {
            return AttackType::ManInTheMiddle;
        }

        // SMB/RDP with large payloads suggests ransomware
        if (event.dest_port == 445 || event.dest_port == 139) && event.payload_size > 5000 {
            return AttackType::Ransomware;
        }

        AttackType::Unknown
    }

    fn calculate_severity(
        &self,
        attack_type: &AttackType,
        event: &NetworkEvent,
        anomaly: Option<f64>,
    ) -> Severity {
        let base = match attack_type {
            AttackType::ZeroDay => 4,
            AttackType::Ransomware => 3,
            AttackType::SqlInjection => 3,
            AttackType::ManInTheMiddle => 2,
            AttackType::DDoS => 2,
            AttackType::BruteForce => 2,
            AttackType::Phishing => 2,
            AttackType::PortScan => 1,
            AttackType::Unknown => 0,
        };

        let anomaly_bonus = anomaly.map(|z| (z as i32).min(3)).unwrap_or(0);

        let repeat_bonus = self
            .ip_profiles
            .get(&event.source_ip)
            .map(|p| if p.total_events > 50 { 2 } else if p.total_events > 10 { 1 } else { 0 })
            .unwrap_or(0);

        let total = base + anomaly_bonus + repeat_bonus;

        match total {
            0..=1 => Severity::Low,
            2..=3 => Severity::Medium,
            4..=5 => Severity::High,
            _ => Severity::Critical,
        }
    }

    fn calculate_threat_score(
        &self,
        attack_type: &AttackType,
        severity: &Severity,
        confidence: f64,
    ) -> u32 {
        let type_score = match attack_type {
            AttackType::ZeroDay => 40,
            AttackType::Ransomware => 35,
            AttackType::SqlInjection => 25,
            AttackType::ManInTheMiddle => 20,
            AttackType::DDoS => 20,
            AttackType::BruteForce => 15,
            AttackType::Phishing => 18,
            AttackType::PortScan => 8,
            AttackType::Unknown => 5,
        };

        let sev_score = match severity {
            Severity::Critical => 40,
            Severity::High => 25,
            Severity::Medium => 15,
            Severity::Low => 5,
        };

        let raw = type_score + sev_score;
        ((raw as f64) * confidence).min(100.0) as u32
    }

    fn generate_report(&self) -> ThreatReport {
        let mut top_attackers: Vec<_> = self.source_stats.iter().collect();
        top_attackers.sort_by(|a, b| b.1.cmp(a.1));
        let top_attackers: Vec<_> = top_attackers.iter().take(10).map(|(&ip, &c)| (ip, c)).collect();

        let mut top_targets: Vec<_> = self.target_stats.iter().collect();
        top_targets.sort_by(|a, b| b.1.cmp(a.1));
        let top_targets: Vec<_> = top_targets.iter().take(10).map(|(&ip, &c)| (ip, c)).collect();

        let threat_level = if self.attack_counter > 400 {
            "CRITICAL"
        } else if self.attack_counter > 200 {
            "HIGH"
        } else if self.attack_counter > 50 {
            "MEDIUM"
        } else {
            "LOW"
        };

        ThreatReport {
            total_events_processed: self.event_counter,
            total_attacks_detected: self.attack_counter,
            attack_distribution: self.attack_stats.clone(),
            severity_distribution: self.severity_stats.clone(),
            top_attackers,
            top_targets,
            threat_level: threat_level.to_string(),
            anomalies_detected: self
                .correlation_engine
                .attack_chains
                .len() as u64,
            processing_time_ms: 0,
        }
    }
}

// ============================================================
// HELPER FUNCTIONS
// ============================================================

fn get_mitre_techniques(attack_type: &AttackType) -> Vec<String> {
    match attack_type {
        AttackType::DDoS => vec![
            "T1498 - Network Denial of Service".into(),
            "T1499 - Endpoint Denial of Service".into(),
        ],
        AttackType::Ransomware => vec![
            "T1486 - Data Encrypted for Impact".into(),
            "T1490 - Inhibit System Recovery".into(),
            "T1078 - Valid Accounts".into(),
        ],
        AttackType::Phishing => vec![
            "T1566 - Phishing".into(),
            "T1598 - Phishing for Information".into(),
        ],
        AttackType::SqlInjection => vec![
            "T1190 - Exploit Public-Facing Application".into(),
            "T1059 - Command and Scripting Interpreter".into(),
        ],
        AttackType::BruteForce => vec![
            "T1110 - Brute Force".into(),
            "T1078 - Valid Accounts".into(),
        ],
        AttackType::ZeroDay => vec![
            "T1203 - Exploitation for Client Execution".into(),
            "T1211 - Exploitation for Defense Evasion".into(),
        ],
        AttackType::ManInTheMiddle => vec![
            "T1557 - Adversary-in-the-Middle".into(),
            "T1040 - Network Sniffing".into(),
        ],
        AttackType::PortScan => vec![
            "T1046 - Network Service Discovery".into(),
        ],
        AttackType::Unknown => vec![],
    }
}

fn get_recommended_action(attack_type: &AttackType, severity: &Severity) -> String {
    let base = match attack_type {
        AttackType::DDoS => "Enable DDoS mitigation, activate rate limiting, contact upstream provider",
        AttackType::Ransomware => "ISOLATE affected systems immediately, verify backups, engage IR team",
        AttackType::Phishing => "Block sender domain, alert users, force credential reset",
        AttackType::SqlInjection => "Block source IP, review WAF rules, audit database access",
        AttackType::BruteForce => "Enforce account lockout, block source IP, enable MFA",
        AttackType::ZeroDay => "CRITICAL: Isolate systems, engage vendor, deploy virtual patching",
        AttackType::ManInTheMiddle => "Verify certificate pinning, check ARP tables, segment network",
        AttackType::PortScan => "Monitor source IP, review firewall rules",
        AttackType::Unknown => "Log and monitor for pattern development",
    };

    let escalation = match severity {
        Severity::Critical => " | ESCALATE TO CISO IMMEDIATELY",
        Severity::High => " | Escalate to SOC Tier 2",
        _ => "",
    };

    format!("{}{}", base, escalation)
}

fn ip_to_country(ip: Ipv4Addr) -> String {
    let first_octet = ip.octets()[0];
    match first_octet {
        58 | 61 | 114 | 116 | 220 => "CN".into(),
        46 | 91 | 95 | 185 => "RU".into(),
        3 | 15 | 23 | 64 | 104 => "US".into(),
        51 | 81 | 86 => "GB".into(),
        82 | 90 | 176 => "FR".into(),
        85 | 89 | 178 => "DE".into(),
        126 | 153 | 210 => "JP".into(),
        121 | 175 | 211 => "KR".into(),
        49 | 103 | 106 => "IN".into(),
        177 | 186 | 200 => "BR".into(),
        5 | 78 => "IR".into(),
        _ => "XX".into(),
    }
}

// ============================================================
// SIMULATION & MAIN
// ============================================================

/// Simple pseudo-random number generator (xorshift)
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        if self.state == 0 { self.state = 1; }
        self.state
    }

    fn next_range(&mut self, min: u64, max: u64) -> u64 {
        if max <= min {
            return min;
        }
        min + (self.next() % (max - min + 1))
    }

    fn next_f64(&mut self) -> f64 {
        (self.next() % 10000) as f64 / 10000.0
    }

    fn next_bool(&mut self, probability: f64) -> bool {
        self.next_f64() < probability
    }
}

fn generate_simulated_event(rng: &mut Rng, timestamp: u64) -> NetworkEvent {
    let attack_sources: Vec<(u8, u8, u8)> = vec![
        (58, 100, 200),  // CN
        (91, 200, 100),  // RU
        (104, 50, 150),  // US
        (81, 30, 80),    // GB
        (85, 60, 120),   // DE
        (175, 45, 176),  // KP
        (5, 100, 200),   // IR
        (186, 50, 100),  // BR
        (49, 80, 160),   // IN
        (79, 40, 90),    // RO
    ];

    let target_ips: Vec<(u8, u8, u8)> = vec![
        (104, 20, 100), (23, 50, 200), (64, 100, 150), // US targets
        (51, 80, 100), (86, 30, 60),   // GB targets
        (85, 100, 200), (89, 50, 100), // DE targets
    ];

    let src_idx = rng.next_range(0, attack_sources.len() as u64 - 1) as usize;
    let tgt_idx = rng.next_range(0, target_ips.len() as u64 - 1) as usize;
    let src = attack_sources[src_idx];
    let tgt = target_ips[tgt_idx];

    let src_ip = Ipv4Addr::new(
        src.0,
        rng.next_range(src.1 as u64, src.2 as u64) as u8,
        rng.next_range(1, 254) as u8,
        rng.next_range(1, 254) as u8,
    );
    let dest_ip = Ipv4Addr::new(
        tgt.0,
        rng.next_range(tgt.1 as u64, tgt.2 as u64) as u8,
        rng.next_range(1, 254) as u8,
        rng.next_range(1, 254) as u8,
    );

    let ports = [22, 80, 443, 445, 3389, 53, 25, 21, 8080, 3306, 5432, 139, 123];
    let dest_port = ports[rng.next_range(0, ports.len() as u64 - 1) as usize];

    let protocol = match rng.next_range(0, 2) {
        0 => Protocol::TCP,
        1 => Protocol::UDP,
        _ => Protocol::ICMP,
    };

    let payload_size = rng.next_range(64, 65535) as u32;

    // Generate payload with occasional attack signatures
    let mut payload = Vec::new();
    if rng.next_bool(0.15) {
        let signatures = [
            b"UNION SELECT * FROM users".as_slice(),
            b"OR 1=1--".as_slice(),
            b".encrypted".as_slice(),
            b"DECRYPT_INSTRUCTIONS.txt".as_slice(),
            b"verify-account".as_slice(),
            b"password-reset".as_slice(),
            b"beacon-callback".as_slice(),
        ];
        let sig = signatures[rng.next_range(0, signatures.len() as u64 - 1) as usize];
        payload.extend_from_slice(sig);
    }

    NetworkEvent {
        timestamp,
        source_ip: src_ip,
        dest_ip: dest_ip,
        source_port: rng.next_range(1024, 65535) as u16,
        dest_port,
        protocol,
        payload_size,
        flags: TcpFlags {
            syn: rng.next_bool(0.4),
            ack: rng.next_bool(0.6),
            fin: rng.next_bool(0.1),
            rst: rng.next_bool(0.05),
            psh: rng.next_bool(0.3),
        },
        payload_signature: payload,
    }
}

fn main() {
    let start_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();

    println!("══════════════════════════════════════════════════════════════════════");
    println!("  CYBERWATCH - Rust High-Performance Attack Analyzer");
    println!("  Network Traffic Analysis & Threat Detection Engine");
    println!("══════════════════════════════════════════════════════════════════════");
    println!();

    let mut analyzer = CyberAnalyzer::new();
    let mut rng = Rng::new(42);
    let num_events = 1000;

    println!("  [*] Analyzing {} network events...", num_events);
    println!();

    let mut critical_events = Vec::new();
    let base_timestamp = 1700000000u64;

    for i in 0..num_events {
        let timestamp = base_timestamp + i;
        let event = generate_simulated_event(&mut rng, timestamp);
        let result = analyzer.analyze_event(&event);

        if result.severity == Severity::Critical || result.severity == Severity::High {
            critical_events.push(result);
        }
    }

    let end_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let processing_time = end_time - start_time;

    // === OUTPUT RESULTS ===
    println!("  ┌─────────────────────────────────────────────────────────────────┐");
    println!("  │                    ANALYSIS COMPLETE                            │");
    println!("  └─────────────────────────────────────────────────────────────────┘");
    println!();

    let report = analyzer.generate_report();

    println!("  Events Processed:   {}", report.total_events_processed);
    println!("  Attacks Detected:   {}", report.total_attacks_detected);
    println!("  Processing Time:    {}ms", processing_time);
    println!(
        "  Throughput:         {:.0} events/sec",
        if processing_time > 0 {
            (num_events as f64 / processing_time as f64) * 1000.0
        } else {
            f64::INFINITY
        }
    );
    println!("  Threat Level:       {}", report.threat_level);
    println!(
        "  Attack Chains:      {}",
        analyzer.correlation_engine.attack_chains.len()
    );
    println!();

    // Attack distribution
    println!("  ── Attack Type Distribution ──────────────────────────────────────");
    let mut sorted_attacks: Vec<_> = report.attack_distribution.iter().collect();
    sorted_attacks.sort_by(|a, b| b.1.cmp(a.1));
    for (attack_type, count) in &sorted_attacks {
        let bar_len = (**count as f64 / num_events as f64 * 40.0) as usize;
        let bar: String = "█".repeat(bar_len);
        println!("  {:<20} {:>4}  {}", attack_type, count, bar);
    }
    println!();

    // Severity distribution
    println!("  ── Severity Distribution ─────────────────────────────────────────");
    let mut sorted_sev: Vec<_> = report.severity_distribution.iter().collect();
    sorted_sev.sort_by(|a, b| b.0.cmp(a.0));
    for (severity, count) in &sorted_sev {
        let bar_len = (**count as f64 / num_events as f64 * 40.0) as usize;
        let bar: String = "▓".repeat(bar_len);
        println!("  {:<12} {:>4}  {}", severity, count, bar);
    }
    println!();

    // Top attackers
    println!("  ── Top 10 Attacker IPs ───────────────────────────────────────────");
    for (ip, count) in report.top_attackers.iter().take(10) {
        let country = ip_to_country(*ip);
        let profile = analyzer.ip_profiles.get(ip);
        let score = profile.map(|p| p.threat_score).unwrap_or(0);
        println!(
            "  {}  [{}]  {:>4} events  threat_score: {}/100",
            ip, country, count, score
        );
    }
    println!();

    // Critical events sample
    println!("  ── Critical/High Severity Events (sample) ─────────────────────────");
    for result in critical_events.iter().take(8) {
        println!(
            "  #{:<5} {} → {}  {} [{}] confidence:{:.0}%  score:{}",
            result.event_id,
            result.source_ip,
            result.dest_ip,
            result.attack_type,
            result.severity,
            result.confidence * 100.0,
            result.threat_score,
        );
        if !result.signatures_matched.is_empty() {
            println!(
                "         Signatures: {}",
                result.signatures_matched.join(", ")
            );
        }
        println!("         MITRE: {}", result.mitre_techniques.join(" | "));
        println!("         Action: {}", result.recommended_action);
        println!();
    }

    // Attack chains
    if !analyzer.correlation_engine.attack_chains.is_empty() {
        println!("  ── Correlated Attack Chains ──────────────────────────────────────");
        for chain in analyzer.correlation_engine.attack_chains.iter().take(5) {
            println!(
                "  Source: {}  Severity: {}",
                chain.source_ip, chain.overall_severity
            );
            println!("  Description: {}", chain.description);
            for (i, stage) in chain.stages.iter().enumerate() {
                println!(
                    "    Stage {}: {} - {}",
                    i + 1,
                    stage.attack_type,
                    stage.description
                );
            }
            println!();
        }
    }

    // IP Profiles
    println!("  ── Threat Profiles (Top IPs) ─────────────────────────────────────");
    let mut profiles: Vec<_> = analyzer.ip_profiles.values().collect();
    profiles.sort_by(|a, b| b.threat_score.cmp(&a.threat_score));
    for profile in profiles.iter().take(5) {
        println!("  IP: {}  [{}]", profile.ip, profile.country);
        println!(
            "    Events: {}  Score: {}/100  Ports: {:?}",
            profile.total_events,
            profile.threat_score,
            &profile.ports_targeted[..profile.ports_targeted.len().min(8)]
        );
        let attack_summary: Vec<String> = profile
            .attack_types
            .iter()
            .map(|(t, c)| format!("{}:{}", t, c))
            .collect();
        println!("    Attacks: {}", attack_summary.join(", "));
        println!();
    }

    println!("══════════════════════════════════════════════════════════════════════");
    println!(
        "  Analysis complete. {} events processed in {}ms.",
        num_events, processing_time
    );
    println!("  Detected {} attacks across {} unique source IPs.",
        report.total_attacks_detected,
        analyzer.ip_profiles.len()
    );
    println!("══════════════════════════════════════════════════════════════════════");
}
