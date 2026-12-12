from __future__ import annotations

from . import logging_setup

from enum import Enum
from typing import Any, Dict

from .terminal_colors_styles import C

APP_NAME    = "OChain"


VERSION     = "v1.0"


DEVELOPER   = "khaled.s.haddad"


WEBSITE     = "owlsec.org"


REPORT_DIR  = "ochain_reports"


LOG_FILE    = "ochain.log"


CONFIG_FILE = "ochain.cfg"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Info"


SEV_SCORE: Dict[str, int] = {
    "Critical": 95, "High": 70, "Medium": 35, "Low": 10, "Info": 2
}


SEV_CLR: Dict[str, str] = {
    "Critical": C.RED + C.BOLD,
    "High":     C.RED,
    "Medium":   C.ORANGE,
    "Low":      C.GREEN,
    "Info":     C.TEAL,
}


class ExitCode(int, Enum):
    OK           = 0
    GENERAL_ERR  = 1
    PERM_DENIED  = 2
    BAD_INPUT    = 3
    SAFETY_BLOCK = 4
    INTERRUPTED  = 130


MITRE_MAP: Dict[str, Dict[str, str]] = {
    "scan":           {"technique": "T1046",  "tactic": "Discovery",          "name": "Network Service Discovery"},
    "remote_svc":     {"technique": "T1021",  "tactic": "Lateral Movement",   "name": "Remote Services"},
    "valid_accounts": {"technique": "T1078",  "tactic": "Defense Evasion",    "name": "Valid Accounts (Indicator)"},
    "bruteforce":     {"technique": "T1110",  "tactic": "Credential Access",  "name": "Brute Force (Indicator)"},
    "cmd":            {"technique": "T1059",  "tactic": "Execution",          "name": "Command Interpreter (Local)"},
    "obfuscation":    {"technique": "T1027",  "tactic": "Defense Evasion",    "name": "Obfuscated Files (Benign)"},
    "lateral_smb":    {"technique": "T1021.002","tactic":"Lateral Movement",  "name": "SMB/Windows Admin Shares"},
    "lateral_ssh":    {"technique": "T1021.004","tactic":"Lateral Movement",  "name": "SSH Lateral Movement"},
    "lateral_rdp":    {"technique": "T1021.001","tactic":"Lateral Movement",  "name": "RDP Lateral Movement"},
    "priv_files":     {"technique": "T1083",  "tactic": "Discovery",          "name": "File & Directory Discovery"},
    "net_share":      {"technique": "T1135",  "tactic": "Discovery",          "name": "Network Share Discovery"},
    "sys_info":       {"technique": "T1082",  "tactic": "Discovery",          "name": "System Information Discovery"},
    "proc_disc":      {"technique": "T1057",  "tactic": "Discovery",          "name": "Process Discovery"},
    "cred_files":     {"technique": "T1552",  "tactic": "Credential Access",  "name": "Unsecured Credentials"},
    "env_disc":       {"technique": "T1614",  "tactic": "Discovery",          "name": "System Location Discovery"},
    "sched_task":     {"technique": "T1053",  "tactic": "Persistence",        "name": "Scheduled Task (Indicator)"},
    "startup":        {"technique": "T1547",  "tactic": "Persistence",        "name": "Boot/Startup Locations"},
    "sudo_check":     {"technique": "T1548",  "tactic": "Privilege Escalation","name":"Abuse Elevation Control"},
    "suid_check":     {"technique": "T1548.001","tactic":"Privilege Escalation","name":"SUID/GUID Binaries"},
    "world_write":    {"technique": "T1222",  "tactic": "Defense Evasion",    "name": "World-Writable Paths"},
    "container":      {"technique": "T1610",  "tactic": "Defense Evasion",    "name": "Container Discovery"},
}


PROFILES: Dict[str, Dict[str, Any]] = {
    "stealth": {
        "max_threads":      20,
        "connect_timeout":  1.2,
        "jitter_min":       0.08,
        "jitter_max":       0.35,
        "description":      "Low noise / slow / minimal footprint",
    },
    "normal": {
        "max_threads":      60,
        "connect_timeout":  0.8,
        "jitter_min":       0.01,
        "jitter_max":       0.12,
        "description":      "Balanced speed and noise",
    },
    "noisy": {
        "max_threads":      150,
        "connect_timeout":  0.5,
        "jitter_min":       0.00,
        "jitter_max":       0.02,
        "description":      "Fast / high noise / maximum coverage",
    },
}


COMMON_SERVICES: Dict[int, str] = {
    21:    "FTP",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    80:    "HTTP",
    110:   "POP3",
    111:   "RPCbind",
    135:   "RPC/WMI",
    139:   "NetBIOS",
    143:   "IMAP",
    389:   "LDAP",
    443:   "HTTPS",
    445:   "SMB",
    465:   "SMTPS",
    514:   "Syslog",
    587:   "SMTP-Submit",
    636:   "LDAPS",
    993:   "IMAPS",
    995:   "POP3S",
    1433:  "MSSQL",
    1521:  "Oracle",
    2049:  "NFS",
    2181:  "Zookeeper",
    3306:  "MySQL",
    3389:  "RDP",
    4443:  "Alt-HTTPS",
    5432:  "PostgreSQL",
    5900:  "VNC",
    5985:  "WinRM-HTTP",
    5986:  "WinRM-HTTPS",
    6379:  "Redis",
    6443:  "K8s-API",
    8080:  "HTTP-Alt",
    8443:  "HTTPS-Alt",
    8888:  "HTTP-Dev",
    9200:  "Elasticsearch",
    9300:  "Elasticsearch-Cluster",
    27017: "MongoDB",
}


CRED_USERNAMES = [
    "administrator", "admin", "root", "user", "guest", "test", "deploy",
    "service", "operator", "backup", "dbadmin", "sysadmin", "nagios",
    "ansible", "jenkins", "gitlab", "docker", "ubuntu", "debian",
]


CRED_PASSWORDS = [
    "Password123!", "admin123", "123456", "welcome1", "P@ssw0rd!",
    "Summer2026!", "Autumn2025!", "Winter2024!", "Spring2023!",
    "Passw0rd", "Admin@2026", "Root@123", "Test1234!", "Qwerty1!",
    "Manager1!", "Company123!", "Welcome123", "Secret123!",
]


SENSITIVE_PATTERNS = [
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
    ".env", ".env.*", "*.env",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "authorized_keys", "known_hosts",
    "*.aws/credentials", "*.kube/config",
    "shadow", "passwd",
    "*.cfg", "*.conf", "*.ini", "*.yaml", "*.yml",
    "*.db", "*.sqlite", "*.sqlite3",
    "*.log",
    "*.bak", "*.backup", "*.old",
    "htpasswd", ".htpasswd",
    "wp-config.php", "config.php", "settings.py", "database.yml",
    "secrets.json", "credentials.json", "service-account.json",
    "*.ovpn",
    "Dockerfile", "docker-compose.yml",
    ".bash_history", ".zsh_history", ".sh_history",
    "*.history",
]
