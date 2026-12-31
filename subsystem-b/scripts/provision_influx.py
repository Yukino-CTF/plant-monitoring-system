"""Create a bucket-scoped writer; never print tokens. InfluxDB must be healthy."""
from pathlib import Path
import requests
ROOT=Path(__file__).resolve().parents[1]
p=ROOT/".env"
lines=p.read_text().splitlines()
env=dict(x.split("=",1) for x in lines if "=" in x and not x.startswith("#"))
url="http://127.0.0.1:"+env["PMS_INFLUX_PORT"]
s=requests.Session();s.headers["Authorization"]="Token "+env["INFLUX_TOKEN"]
def call(method,path,**kw):
    r=s.request(method,url+path,timeout=15,**kw);r.raise_for_status();return r.json()
org=call("GET","/api/v2/orgs",params={"org":"grp3"})["orgs"][0]["id"]
bucket=call("GET","/api/v2/buckets",params={"orgID":org,"name":"security"})["buckets"][0]["id"]
permissions=[{"action":"write","resource":{"type":"buckets","id":bucket,"orgID":org}}]
if env["PMS_INFLUX_WRITE_TOKEN"]!="NOT_PROVISIONED":
    r=requests.post(url+"/api/v2/write",params={"org":"grp3","bucket":"security","precision":"s"},
        headers={"Authorization":"Token "+env["PMS_INFLUX_WRITE_TOKEN"]},data="pms_bootstrap count=1i",timeout=10)
    r.raise_for_status();print("WRITER_ALREADY_VALID")
else:
    a=call("POST","/api/v2/authorizations",json={"orgID":org,"description":"PMS Node-RED writer","permissions":permissions})
    p.write_text("\n".join("PMS_INFLUX_WRITE_TOKEN="+a["token"] if x.startswith("PMS_INFLUX_WRITE_TOKEN=") else x for x in lines)+"\n")
    print("SCOPED_WRITER_CREATED")
