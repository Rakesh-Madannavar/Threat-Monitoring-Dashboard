import React, { useEffect, useState } from 'react';
import { Shield, Play, Trash2, Download, AlertTriangle } from 'lucide-react';

export default function App() {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [stats, setStats] = useState({ Critical: 0, High: 0, Medium: 0, Low: 0 });

  const fetchAlerts = async () => {
    const res = await fetch('/api/alerts');
    const data = await res.json();
    setAlerts(data);
    
    const newStats = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    data.forEach((a: any) => {
      if (newStats[a.severity as keyof typeof newStats] !== undefined) {
        newStats[a.severity as keyof typeof newStats]++;
      }
    });
    setStats(newStats);
  };

  useEffect(() => {
    fetchAlerts();
  }, []);

  const runScan = async () => {
    await fetch('/api/scan', { method: 'POST' });
    fetchAlerts();
  };

  const clearAlerts = async () => {
    await fetch('/api/clear', { method: 'POST' });
    fetchAlerts();
  };

  const exportCsv = () => {
    const header = ['ID', 'Timestamp', 'IP Address', 'Alert Type', 'Severity', 'Description'];
    const rows = alerts.map(a => [a.id, a.timestamp, a.ip_address, a.alert_type, a.severity, a.description]);
    const csvContent = "data:text/csv;charset=utf-8," + [header, ...rows].map(e => e.join(",")).join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "alerts.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'Critical': return 'bg-red-500 text-white';
      case 'High': return 'bg-orange-500 text-white';
      case 'Medium': return 'bg-yellow-400 text-black';
      case 'Low': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  return (
    <div className="min-h-screen bg-neutral-950 text-neutral-200 p-8 font-sans">
      <div className="max-w-7xl mx-auto space-y-8">
        
        {/* Header */}
        <div className="flex flex-col md:flex-row justify-between items-center border-b border-neutral-800 pb-6">
          <div className="flex items-center space-x-3 mb-4 md:mb-0">
            <Shield className="w-8 h-8 text-blue-500" />
            <h1 className="text-2xl font-bold text-white">SOC Threat Monitoring Dashboard</h1>
          </div>
          <div className="flex space-x-4">
            <button onClick={runScan} className="flex items-center px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-md transition-colors">
              <Play className="w-4 h-4 mr-2" /> Run Scan
            </button>
            <button onClick={clearAlerts} className="flex items-center px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-md transition-colors">
              <Trash2 className="w-4 h-4 mr-2" /> Clear
            </button>
            <button onClick={exportCsv} className="flex items-center px-4 py-2 bg-neutral-700 hover:bg-neutral-600 text-white rounded-md transition-colors">
              <Download className="w-4 h-4 mr-2" /> Export CSV
            </button>
          </div>
        </div>

        {/* Stats */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-6">
          <div className="bg-neutral-900 p-6 rounded-xl border border-neutral-800 flex flex-col items-center justify-center">
            <h3 className="text-neutral-400 text-sm font-medium uppercase tracking-wider mb-2">Total Alerts</h3>
            <p className="text-4xl font-bold text-white">{alerts.length}</p>
          </div>
          <div className="bg-neutral-900 p-6 rounded-xl border border-neutral-800 flex flex-col items-center justify-center">
            <h3 className="text-neutral-400 text-sm font-medium uppercase tracking-wider mb-2">Critical</h3>
            <p className="text-4xl font-bold text-red-500">{stats.Critical}</p>
          </div>
          <div className="bg-neutral-900 p-6 rounded-xl border border-neutral-800 flex flex-col items-center justify-center">
            <h3 className="text-neutral-400 text-sm font-medium uppercase tracking-wider mb-2">High</h3>
            <p className="text-4xl font-bold text-orange-500">{stats.High}</p>
          </div>
          <div className="bg-neutral-900 p-6 rounded-xl border border-neutral-800 flex flex-col items-center justify-center">
            <h3 className="text-neutral-400 text-sm font-medium uppercase tracking-wider mb-2">Medium</h3>
            <p className="text-4xl font-bold text-yellow-400">{stats.Medium}</p>
          </div>
          <div className="bg-neutral-900 p-6 rounded-xl border border-neutral-800 flex flex-col items-center justify-center">
            <h3 className="text-neutral-400 text-sm font-medium uppercase tracking-wider mb-2">Low</h3>
            <p className="text-4xl font-bold text-green-500">{stats.Low}</p>
          </div>
        </div>

        {/* Table */}
        <div className="bg-neutral-900 rounded-xl border border-neutral-800 overflow-hidden">
          <div className="p-6 border-b border-neutral-800">
            <h2 className="text-lg font-semibold text-white flex items-center">
              <AlertTriangle className="w-5 h-5 mr-2 text-yellow-500" /> Recent Alerts
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-neutral-950/50">
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">ID</th>
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">Timestamp</th>
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">IP Address</th>
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">Alert Type</th>
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">Severity</th>
                  <th className="px-6 py-4 text-sm font-medium text-neutral-400">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800">
                {alerts.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-6 py-8 text-center text-neutral-500">
                      No alerts found. Run a scan to detect threats.
                    </td>
                  </tr>
                ) : (
                  alerts.map((alert) => (
                    <tr key={alert.id} className="hover:bg-neutral-800/50 transition-colors">
                      <td className="px-6 py-4 text-sm text-neutral-300">#{alert.id}</td>
                      <td className="px-6 py-4 text-sm text-neutral-300 font-mono">{alert.timestamp}</td>
                      <td className="px-6 py-4 text-sm text-neutral-300 font-mono">{alert.ip_address}</td>
                      <td className="px-6 py-4 text-sm font-medium text-white">{alert.alert_type}</td>
                      <td className="px-6 py-4">
                        <span className={`px-2.5 py-1 rounded-full text-xs font-bold uppercase tracking-wider ${getSeverityColor(alert.severity)}`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td className="px-6 py-4 text-sm text-neutral-400">{alert.description}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

      </div>
    </div>
  );
}
