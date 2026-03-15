# config.py

# Thresholds for attack detection
FAILED_LOGIN_LIMIT = 5
PORT_SCAN_LIMIT = 10

# Blacklisted IP Addresses
BLACKLISTED_IPS = [
    "192.168.1.100",
    "10.0.0.55",
    "203.0.113.42"
]

# Suspicious URLs
SUSPICIOUS_URLS = [
    "/admin",
    "/phpmyadmin",
    "/wp-login.php",
    "/etc/passwd",
    "/.git"
]

# Database configuration
DATABASE_URI = "alerts.db"
