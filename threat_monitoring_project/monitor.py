import os
import time
import threading
from parser import parse_log_line
from detector import ThreatDetector

def tail_log_file(log_file_path, detector):
    """
    Tails the log file in real-time, waiting for new lines.
    """
    if not os.path.exists(log_file_path):
        print(f"Log file {log_file_path} not found. Waiting for it to be created...")
        while not os.path.exists(log_file_path):
            time.sleep(1)
    
    print(f"Starting real-time monitoring on {log_file_path}...")
    with open(log_file_path, 'r') as file:
        # Move to the end of the file to only read new lines
        file.seek(0, os.SEEK_END)
        while True:
            line = file.readline()
            if not line:
                time.sleep(0.5)
                continue
            
            parsed_event = parse_log_line(line)
            if parsed_event:
                detector.analyze_event(parsed_event)

def start_realtime_monitoring(log_file_path="logs.txt"):
    """
    Starts the real-time log monitoring in a separate background thread.
    """
    detector = ThreatDetector()
    monitor_thread = threading.Thread(target=tail_log_file, args=(log_file_path, detector), daemon=True)
    monitor_thread.start()
    print("Real-time monitoring thread started.")

def run_monitoring_scan(log_file_path="logs.txt"):
    """
    Reads the log file line by line, parses it, and sends it to the detection engine.
    """
    if not os.path.exists(log_file_path):
        print(f"Log file {log_file_path} not found.")
        return False

    detector = ThreatDetector()
    
    print(f"Starting scan on {log_file_path}...")
    with open(log_file_path, 'r') as file:
        for line in file:
            parsed_event = parse_log_line(line)
            if parsed_event:
                detector.analyze_event(parsed_event)
    
    print("Scan completed.")
    return True
