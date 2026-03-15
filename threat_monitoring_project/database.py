import sqlite3
import os
from config import DATABASE_URI

def get_db_connection():
    conn = sqlite3.connect(DATABASE_URI)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def insert_alert(timestamp, ip_address, alert_type, severity, description):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, ip_address, alert_type, severity, description)
        VALUES (?, ?, ?, ?, ?)
    ''', (timestamp, ip_address, alert_type, severity, description))
    conn.commit()
    conn.close()

def get_all_alerts():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM alerts ORDER BY id DESC')
    alerts = cursor.fetchall()
    conn.close()
    return alerts

def clear_all_alerts():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM alerts')
    conn.commit()
    conn.close()
