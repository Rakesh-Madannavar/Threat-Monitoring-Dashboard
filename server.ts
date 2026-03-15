import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

// Configuration matching Python
const FAILED_LOGIN_LIMIT = 5;
const PORT_SCAN_LIMIT = 10;
const BLACKLISTED_IPS = ["192.168.1.100", "10.0.0.55", "203.0.113.42"];
const SUSPICIOUS_URLS = ["/admin", "/phpmyadmin", "/wp-login.php", "/etc/passwd", "/.git"];

let alerts: any[] = [];
let alertIdCounter = 1;

function parseLogLine(line: string) {
    const pattern = /\[(.*?)\]\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\w+)\s+(.*)/;
    const match = line.trim().match(pattern);
    if (match) {
        return {
            timestamp: match[1],
            ip_address: match[2],
            event_type: match[3],
            message: match[4]
        };
    }
    return null;
}

class ThreatDetector {
    failedLogins: Record<string, number> = {};
    portAccesses: Record<string, number> = {};

    analyzeEvent(event: any) {
        if (!event) return;

        const { ip_address: ip, event_type, message, timestamp } = event;

        // 1. Blacklisted IP
        if (BLACKLISTED_IPS.includes(ip)) {
            this.triggerAlert(timestamp, ip, "Blacklisted IP", "Critical", `Access attempt from blacklisted IP: ${ip}`);
        }

        // 2. Brute Force
        if (event_type === "LOGIN_FAIL") {
            this.failedLogins[ip] = (this.failedLogins[ip] || 0) + 1;
            if (this.failedLogins[ip] >= FAILED_LOGIN_LIMIT) {
                this.triggerAlert(timestamp, ip, "Brute Force Attack", "High", `Multiple failed login attempts (${this.failedLogins[ip]} attempts)`);
                this.failedLogins[ip] = 0;
            }
        } else if (event_type === "LOGIN_SUCCESS") {
            if (this.failedLogins[ip]) this.failedLogins[ip] = 0;
        }

        // 3. Suspicious URL
        if (event_type === "URL_ACCESS") {
            for (const url of SUSPICIOUS_URLS) {
                if (message.includes(url)) {
                    this.triggerAlert(timestamp, ip, "Suspicious URL Access", "Medium", `Attempted to access restricted URL: ${url}`);
                }
            }
        }

        // 4. Port Scanning
        if (event_type === "PORT_ACCESS") {
            this.portAccesses[ip] = (this.portAccesses[ip] || 0) + 1;
            if (this.portAccesses[ip] >= PORT_SCAN_LIMIT) {
                this.triggerAlert(timestamp, ip, "Port Scanning", "Low", `High number of port access requests (${this.portAccesses[ip]} ports)`);
                this.portAccesses[ip] = 0;
            }
        }
    }

    triggerAlert(timestamp: string, ip_address: string, alert_type: string, severity: string, description: string) {
        alerts.unshift({
            id: alertIdCounter++,
            timestamp,
            ip_address,
            alert_type,
            severity,
            description
        });
    }
}

function runScan() {
    alerts = [];
    alertIdCounter = 1;
    const logFilePath = path.join(__dirname, 'threat_monitoring_project', 'logs.txt');
    if (fs.existsSync(logFilePath)) {
        const detector = new ThreatDetector();
        const lines = fs.readFileSync(logFilePath, 'utf-8').split('\n');
        for (const line of lines) {
            if (line.trim()) {
                const event = parseLogLine(line);
                if (event) detector.analyzeEvent(event);
            }
        }
    }
}

// Run initial scan
runScan();

app.get('/api/alerts', (req, res) => {
    res.json(alerts);
});

app.post('/api/scan', (req, res) => {
    runScan();
    res.json({ success: true });
});

app.post('/api/clear', (req, res) => {
    alerts = [];
    res.json({ success: true });
});

async function startServer() {
    const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa'
    });
    app.use(vite.middlewares);

    app.listen(PORT, '0.0.0.0', () => {
        console.log(`Server running on port ${PORT}`);
    });
}

startServer();
