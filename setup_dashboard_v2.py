import requests
import time
import json

# Dashboard Configuration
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
        "title": "Total Bounty Estimate",
        "type": "stat",
        "gridPos": {"h": 8, "w": 6, "x": 12, "y": 0},
        "targets": [{"expr": "leviathan_bounty_estimate_total"}],
        "datasource": "Prometheus",
        "fieldConfig": {"defaults": {"unit": "currencyUSD"}}
      },
      {
        "title": "Active Agents",
        "type": "gauge",
        "gridPos": {"h": 8, "w": 6, "x": 18, "y": 0},
        "targets": [{"expr": "leviathan_active_agents"}],
        "datasource": "Prometheus"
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

def try_auth():
    """Try default credentials, then custom credentials"""
    creds = [("admin", "admin"), ("admin", "leviathan")]
    for user, pwd in creds:
        try:
            r = requests.get(f"{GRAFANA_URL}/api/health", auth=(user, pwd), timeout=2)
            # Try to hit a protected endpoint to verify auth
            r = requests.get(f"{GRAFANA_URL}/api/org", auth=(user, pwd), timeout=2)
            if r.status_code == 200:
                print(f"✅ Authenticated with password: '{pwd}'")
                return (user, pwd)
        except:
            pass
    return None

def setup():
    print("⏳ Connecting to Grafana...")
    auth = try_auth()
    
    if not auth:
        print("❌ Could not authenticate to Grafana. Check if container is running.")
        return

    # 1. Add Prometheus Data Source
    ds_payload = {
        "name": "Prometheus",
        "type": "prometheus",
        "url": "http://prometheus:9090",
        "access": "proxy",
        "isDefault": True
    }
    
    try:
        r = requests.post(f"{GRAFANA_URL}/api/datasources", json=ds_payload, auth=auth)
        if r.status_code in [200, 409]: # 409 means already exists
            print("✅ Prometheus data source configured.")
        else:
            print(f"⚠️ Data source warning: {r.text}")
    except Exception as e:
        print(f"⚠️ Data source error: {e}")

    # 2. Create Dashboard
    try:
        r = requests.post(f"{GRAFANA_URL}/api/dashboards/db", json=dashboard_json, auth=auth)
        if r.status_code == 200:
            print("\nSUCCESS! 🚀")
            print(f"Your dashboard is ready at: {GRAFANA_URL}")
            print("Log in with admin / leviathan (or admin)")
        else:
            print(f"❌ Dashboard creation failed: {r.text}")
    except Exception as e:
        print(f"❌ Error creating dashboard: {e}")

if __name__ == "__main__":
    setup()
