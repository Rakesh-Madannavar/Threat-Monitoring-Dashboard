from flask import Flask, render_template, request, redirect, url_for, jsonify, Response
from database import init_db, get_all_alerts, clear_all_alerts
from monitor import run_monitoring_scan, start_realtime_monitoring
import csv
import io

app = Flask(__name__)

# Initialize database on startup
init_db()

# Start real-time monitoring in the background
start_realtime_monitoring('logs.txt')

@app.route('/')
def dashboard():
    alerts = get_all_alerts()
    
    # Calculate statistics for charts
    stats = {
        'Low': 0, 'Medium': 0, 'High': 0, 'Critical': 0
    }
    for alert in alerts:
        severity = alert['severity']
        if severity in stats:
            stats[severity] += 1
            
    return render_template('dashboard.html', alerts=alerts, stats=stats)

@app.route('/run_scan', methods=['POST'])
def run_scan():
    run_monitoring_scan('logs.txt')
    return redirect(url_for('dashboard'))

@app.route('/clear_alerts', methods=['POST'])
def clear_alerts():
    clear_all_alerts()
    return redirect(url_for('dashboard'))

@app.route('/export_csv')
def export_csv():
    alerts = get_all_alerts()
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write header
    writer.writerow(['ID', 'Timestamp', 'IP Address', 'Alert Type', 'Severity', 'Description'])
    
    # Write data
    for alert in alerts:
        writer.writerow([alert['id'], alert['timestamp'], alert['ip_address'], alert['alert_type'], alert['severity'], alert['description']])
        
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=alerts.csv"}
    )

if __name__ == '__main__':
    # Run on port 3000 as required by the environment
    app.run(debug=True, host='0.0.0.0', port=3000)
