import re

def parse_log_line(line):
    """
    Parses a log line to extract timestamp, IP address, event type, and message.
    Expected format: [TIMESTAMP] IP_ADDRESS EVENT_TYPE MESSAGE
    Example: [2023-10-27 10:15:30] 192.168.1.10 LOGIN_FAIL User admin failed to login
    """
    # Regex pattern to match the log format
    pattern = r'\[(.*?)\]\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\w+)\s+(.*)'
    match = re.match(pattern, line.strip())
    
    if match:
        return {
            'timestamp': match.group(1),
            'ip_address': match.group(2),
            'event_type': match.group(3),
            'message': match.group(4)
        }
    return None
