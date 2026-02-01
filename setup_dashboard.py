import requests
import time
import json
import os

# Define the Dashboard JSON directly (simplified from your source)
dashboard_json = {
  "dashboard": {
    "id": None,
    "title": "Leviathan V2-Neural Overview",
    "tags": ["leviathan", "bug-bounty"],
    "timezone": "browser",
    "panels": [
      {
        "title": "Findings Over Time",
        "type": "timeseries",
        "gridPos": {"h": 8, "w": 12, "x": 0, "y": 0},
        "targets": [{"expr": "rate(leviathan_findings_total[5m])", "legendFormat": "{{agent_type}} - {{vuln_type}}"}],
        "datasource": "Prometheus"
      },
      {
        "title": "CPU Utilization",
        "type": "gauge",
        "gridPos": {"h": 8, "w": 6, "x": 12, "y": 0},
        "targets": [{"expr": "leviathan_cpu_utilization"}],
        "datasource": "Prometheus",
        "fieldConfig": {"defaults": {"min": 0, "max": 100, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 85}]}}}
      },
      {
        "title": "Total Bounty Estimate",
        "type": "stat",
        "gridPos": {"h": 8, "w": 6, "x": 18, "y": 0},
        "targets": [{"expr": "leviathan_bounty_estimate_total"}],
        "datasource": "Prometheus",
        "fieldConfig": {"defaults": {"unit": "currencyUSD"}}
      },
      {
        "title": "Queue Depths",
        "type": "timeseries",
        "gridPos": {"h": 8, "w": 12, "x": 0, "y": 8},
        "targets": [{"expr": "leviathan_queue_depth", "legendFormat": "{{queue_name}}"}],
        "datasource": "Prometheus"
      }
    ],
    "refresh": "5s",
    "schemaVersion": 38,
    "version": 16
  },
  "overwrite": True
}

GRAFANA_URL = "http://localhost:3000"
AUTH = ("admin", "admin") # Default docker credentials

def wait_for_grafana():
    print("⏳ Waiting for Grafana to come online...")
    for _ in range(30):
        try:
            requests.get(f"{GRAFANA_URL}/api/health", timeout=1)
            return True
        except:
            time.sleep(2)
    return False

def setup():
    if not wait_for_grafana():
        print("❌ Grafana is not reachable. Is the container running?")
        return

    # 1. Add Prometheus Data Source
    datasource_payload = {
        "name": "Prometheus",
        "type": "prometheus",
        "url": "http://prometheus:9090",
        "access": "proxy",
        "isDefault": True
    }
    
    try:
        r = requests.post(f"{GRAFANA_URL}/api/datasources", json=datasource_payload, auth=AUTH)
        if r.status_code in [200, 409]:
            print("✅ Prometheus data source configured.")
        else:
            print(f"⚠️ Data source config failed: {r.text}")
    except Exception as e:
        print(f"⚠️ Error configuring data source: {e}")

    # 2. Create Dashboard
    try:
        r = requests.post(f"{GRAFANA_URL}/api/dashboards/db", json=dashboard_json, auth=AUTH)
        if r.status_code == 200:
            print("✅ Dashboard 'Leviathan V2-Neural Overview' created successfully!")
            print(f"👉 View it here: {GRAFANA_URL}")
        else:
            print(f"❌ Dashboard creation failed: {r.text}")
    except Exception as e:
        print(f"❌ Error creating dashboard: {e}")

if __name__ == "__main__":
    setup()
