from config import FAILED_LOGIN_LIMIT, PORT_SCAN_LIMIT, BLACKLISTED_IPS, SUSPICIOUS_URLS
from database import insert_alert

class ThreatDetector:
    def __init__(self):
        # State tracking for stateful detections
        self.failed_logins = {} # IP -> count
        self.port_accesses = {} # IP -> count

    def analyze_event(self, event):
        """
        Analyzes a single parsed event and generates alerts if suspicious activity is detected.
        """
        if not event:
            return

        ip = event['ip_address']
        event_type = event['event_type']
        message = event['message']
        timestamp = event['timestamp']

        # 1. Blacklisted IP Detection
        if ip in BLACKLISTED_IPS:
            self.trigger_alert(
                timestamp, ip, "Blacklisted IP", "Critical",
                f"Access attempt from blacklisted IP: {ip}"
            )

        # 2. Brute Force Detection (Multiple Failed Logins)
        if event_type == "LOGIN_FAIL":
            self.failed_logins[ip] = self.failed_logins.get(ip, 0) + 1
            if self.failed_logins[ip] >= FAILED_LOGIN_LIMIT:
                self.trigger_alert(
                    timestamp, ip, "Brute Force Attack", "High",
                    f"Multiple failed login attempts ({self.failed_logins[ip]} attempts)"
                )
                # Reset counter after alert to avoid spamming
                self.failed_logins[ip] = 0
        elif event_type == "LOGIN_SUCCESS":
            # Reset on success
            if ip in self.failed_logins:
                self.failed_logins[ip] = 0

        # 3. Suspicious URL Access
        if event_type == "URL_ACCESS":
            for url in SUSPICIOUS_URLS:
                if url in message:
                    self.trigger_alert(
                        timestamp, ip, "Suspicious URL Access", "Medium",
                        f"Attempted to access restricted URL: {url}"
                    )

        # 4. Port Scanning Behavior
        if event_type == "PORT_ACCESS":
            self.port_accesses[ip] = self.port_accesses.get(ip, 0) + 1
            if self.port_accesses[ip] >= PORT_SCAN_LIMIT:
                self.trigger_alert(
                    timestamp, ip, "Port Scanning", "Low",
                    f"High number of port access requests ({self.port_accesses[ip]} ports)"
                )
                self.port_accesses[ip] = 0

    def trigger_alert(self, timestamp, ip_address, alert_type, severity, description):
        """
        Stores the alert in the database.
        """
        insert_alert(timestamp, ip_address, alert_type, severity, description)
        print(f"[ALERT] {severity} - {alert_type} from {ip_address}: {description}")
