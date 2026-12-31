from pathlib import Path
import json
import os
import requests
root=Path(__file__).resolve().parents[1]
env=dict(x.split("=",1) for x in (root/".env").read_text().splitlines() if "=" in x and not x.startswith("#"))
url="http://127.0.0.1:"+env["PMS_GRAFANA_PORT"]
s=requests.Session();s.auth=("secadmin",env["GRAFANA_PASSWORD"])
model=json.loads((root/"grafana/plant-history.json").read_text())
r=s.get(url+"/api/datasources/uid/pms-security-influxdb",timeout=10);r.raise_for_status()
r=s.get(url+"/api/dashboards/uid/"+model["uid"],timeout=10)
if r.status_code==200:print("PLANT_DASHBOARD_EXISTS_PRESERVED")
elif r.status_code==404:
    r=s.post(url+"/api/dashboards/db",json={"dashboard":model,"overwrite":False},timeout=15);r.raise_for_status();print("PLANT_DASHBOARD_CREATED")
else:r.raise_for_status()
