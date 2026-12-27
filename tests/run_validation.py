"""Read-only health/functional checks plus opt-in controlled local negative probes.
Results are evidence only when actually executed; no fabricated PASS."""
import argparse, ast, csv, datetime, json, os, ssl, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
B=ROOT/"subsystem-b"
results=[]
def check(gate,name,fn):
    try:
        detail=fn()
        results.append(dict(gate=gate,test=name,result="PASS",detail=str(detail or "")))
    except Exception as e:
        results.append(dict(gate=gate,test=name,result="FAIL",detail=type(e).__name__))
    print(results[-1]["result"],gate,name)
def pending(gate,name,detail):
    results.append(dict(gate=gate,test=name,result="NOT_RUN",detail=detail));print("NOT_RUN",gate,name)
def need(cond,msg="assertion failed"):
    if not cond:raise AssertionError(msg)
def static():
    def py():
        paths=list((B/"scripts").glob("*.py"))+list((B/"simulator").glob("*.py"))+list((B/"logshipper").glob("*.py"))+[Path(__file__)]
        for p in paths:ast.parse(p.read_text(encoding="utf-8"),filename=str(p))
        return str(len(paths))+" Python files parse"
    check("STATIC","Python syntax",py)
    def flows():
        a=json.loads((B/"node-red/flows.json").read_text());ids={n["id"] for n in a}
        need(len(ids)==len(a))
        for n in a:
            for w in n.get("wires",[]):
                need(set(w)<=ids)
            for k in ("z","broker","tls","group","page","ui","theme"):
                if n.get(k) and k in n and not (k=="broker" and n["type"]=="mqtt-broker"):need(n[k] in ids)
            need(set(n.get("links",[]))<=ids)
        return f"{len(a)} nodes; all references resolve"
    check("STATIC","Flow graph",flows)
    def schema():
        import jsonschema
        s=json.loads((ROOT/"contracts/telemetry.schema.json").read_text());v=jsonschema.Draft202012Validator(s)
        need(v.is_valid(json.loads((ROOT/"contracts/fixtures/telemetry.valid.json").read_text())))
        need(not v.is_valid(json.loads((ROOT/"contracts/fixtures/telemetry.invalid.json").read_text())))
        return "valid accepted; invalid rejected"
    check("STATIC","Contract fixtures",schema)
def runtime(negative):
    import requests
    env=dict(x.split("=",1) for x in (B/".env").read_text().splitlines() if "=" in x and not x.startswith("#"))
    influx="http://127.0.0.1:"+env["PMS_INFLUX_PORT"]
    graf="http://127.0.0.1:"+env["PMS_GRAFANA_PORT"]
    nr="http://127.0.0.1:"+env["PMS_NODE_RED_PORT"]
    def compose(*a):
        return subprocess.check_output(["docker","compose",*a],cwd=B,text=True,stderr=subprocess.DEVNULL)
    def health():
        expected={"mosquitto","nodered","gateway","mobius","mysql","influxdb","grafana","monitoring_proxy","logshipper"}
        raw=compose("ps","--format","json")
        try:
            x=json.loads(raw);a=x if isinstance(x,list) else [x]
        except json.JSONDecodeError:a=[json.loads(l) for l in raw.splitlines() if l.strip()]
        by={x["Service"]:x for x in a};need(expected<=by.keys())
        for service in expected:
            need(by[service]["State"]=="running")
            if service in ("mysql","influxdb"):need(by[service]["Health"]=="healthy")
        return "nine core services running"
    check("V1","Compose health",health)
    def getok(url):
        r=requests.get(url,timeout=8);need(r.status_code==200);return "HTTP 200"
    check("V1","Influx health",lambda:getok(influx+"/health"))
    check("V1","Grafana health",lambda:getok(graf+"/api/health"))
    def authquery(query):
        r=requests.post(influx+"/api/v2/query",params={"org":"grp3"},
             headers={"Authorization":"Token "+env["INFLUX_TOKEN"],"Accept":"application/csv","Content-Type":"application/vnd.flux"},data=query,timeout=12)
        need(r.status_code==200);return r.text
    def query_rows(measurement,field):
        text=authquery('from(bucket:"security") |> range(start:-5m) |> filter(fn:(r)=>r._measurement=="'+measurement+'" and r._field=="'+field+'") |> last()')
        rows=list(csv.DictReader(l for l in text.splitlines() if l and not l.startswith("#")))
        return [r for r in rows if r.get("_value") is not None and r.get("_value")!="_value"]
    def latest():
        script="""const fs=require('fs'),https=require('https'),crypto=require('crypto');let r=https.get('https://gateway:8443/Mobius/plant01/telemetry/la',{ca:fs.readFileSync('/pki/ca.crt'),cert:fs.readFileSync('/pki/nodered.crt'),key:fs.readFileSync('/pki/nodered.key'),headers:{'X-M2M-Origin':process.env.PMS_AE_ORIGIN,'X-M2M-RI':crypto.randomUUID(),'X-M2M-RVI':'3'}},res=>{let s='';res.on('data',x=>s+=x);res.on('end',()=>{if(res.statusCode!==200||res.headers['x-m2m-rsc']!=='2000')process.exit(1);console.log(JSON.stringify(JSON.parse(JSON.parse(s)['m2m:cin'].con)));});});r.on('error',()=>process.exit(1));r.setTimeout(8000,()=>r.destroy());"""
        p=json.loads(compose("exec","-T","nodered","node","-e",script));need(p["device"]=="plant01");need(abs(time.time()-p["ts"])<120)
        return p
    def end_to_end():
        p=latest()
        # Match the same device timestamp, not an arbitrary last row.
        query='from(bucket:"security") |> range(start:-5m) |> filter(fn:(r)=>r._measurement=="plant_telemetry" and r.device=="plant01") |> pivot(rowKey:["_time"],columnKey:["_field"],valueColumn:"_value")'
        raw=authquery(query)
        rows=list(csv.DictReader(l for l in raw.splitlines() if l and not l.startswith("#")))
        match=[r for r in rows if r.get("device_ts")==str(p["ts"]) and r.get("soil_moisture") and r.get("pump_status")]
        need(any(abs(float(r["soil_moisture"])-p["soil_moisture"])<.0001 and (r["pump_status"].lower()=="true")==p["pump_status"] for r in match))
        return "matching recent device timestamp, moisture and pump status in Mobius and InfluxDB"
    check("V2/V3","mTLS latest retrieval and matched telemetry",end_to_end)
    def ds():
        r=requests.get(graf+"/api/datasources/uid/pms-security-influxdb",auth=("secadmin",env["GRAFANA_PASSWORD"]),timeout=8)
        need(r.status_code==200);need(r.json()["url"]=="http://influxdb:8086")
        for uid in ("pms-iot-security-centre","pms-plant-history"):
            need(requests.get(graf+"/api/dashboards/uid/"+uid,auth=("secadmin",env["GRAFANA_PASSWORD"]),timeout=8).status_code==200)
        return "datasource and both dashboards exist"
    check("V3","Grafana provisioning",ds)
    def unauth():
        r=requests.get(nr+"/dashboard/plant",timeout=8,allow_redirects=False);need(r.status_code==401);return "anonymous HTTP 401"
    check("V4","Plant dashboard anonymous denial",unauth)
    def writer():
        r=requests.post(influx+"/api/v2/query",params={"org":"grp3"},headers={"Authorization":"Token "+env["PMS_INFLUX_WRITE_TOKEN"],"Content-Type":"application/vnd.flux"},data='from(bucket:"security") |> range(start:-1m)',timeout=10)
        need(r.status_code in (401,403));return "writer cannot query"
    check("V4","Scoped writer denial",writer)
    def broker_probe(cert=True,topic=None,payload=None):
        import paho.mqtt.client as mqtt
        from threading import Event
        ready=Event();state={}
        c=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id="pms-validation-"+str(time.time_ns()),protocol=mqtt.MQTTv5)
        tls={"ca_certs":str(B/"pki/plant01/ca.crt")}
        if cert:tls.update(certfile=str(B/"pki/plant01/plant01.crt"),keyfile=str(B/"pki/plant01/plant01.key"))
        c.tls_set(**tls)
        def on_connect(c,u,f,rc,p):state["accepted"]=not rc.is_failure;ready.set()
        def on_publish(c,u,mid,rc,p):state["pub_denied"]=rc.is_failure;ready.set()
        c.on_connect=on_connect;c.on_publish=on_publish
        try:
            c.connect("127.0.0.1",int(env["PMS_MQTT_PORT"]),10);c.loop_start()
            ready.wait(8)
            if topic and state.get("accepted"):
                ready.clear();c.publish(topic,payload or "{}",qos=1);ready.wait(8)
            return state
        except (ssl.SSLError,ConnectionResetError,BrokenPipeError):
            return {"tls_rejected":True}
        finally:c.disconnect();c.loop_stop()
    if negative:
        def positive():
            need(broker_probe().get("accepted") is True);return "valid cert accepted"
        check("V4","MQTT valid certificate",positive)
        def no_cert():
            s=broker_probe(False);need(s.get("tls_rejected") or s.get("accepted") is False);return "no-cert rejected"
        check("V4","MQTT missing certificate",no_cert)
        def acl():
            s=broker_probe(True,"campus/pms-test-denied/telemetry");need(s.get("pub_denied") is True);return "MQTT v5 PUBACK denied"
        check("V4","MQTT unauthorized publish",acl)
        def detect():
            start=time.time()
            s=broker_probe(True,"campus/plant01/telemetry",json.dumps({"device":"plant01","soil_moisture":142,"pump_status":False,"ts":int(start)}))
            need(s.get("accepted") is True)
            query='from(bucket:"security") |> range(start: '+datetime.datetime.fromtimestamp(start,datetime.timezone.utc).isoformat().replace("+00:00","Z")+' ) |> filter(fn:(r)=>r._measurement=="alerts" and r.rule=="invalid-telemetry" and r._field=="count")'
            while time.time()-start<60:
                raw=authquery(query)
                rows=list(csv.DictReader(l for l in raw.splitlines() if l and not l.startswith("#")))
                if any(r.get("_value")=="1" for r in rows):return "alert observed after %.2f s"%(time.time()-start)
                time.sleep(1)
            raise AssertionError("alert not observed")
        check("V5","Invalid payload alert observed <60s",detect)
    else:pending("V4/V5","Controlled MQTT and alert probes","Run --negative on your isolated simulator stack")
    check("V5","Security event ingestion",lambda:need(bool(query_rows("secevents","count"))))
    pending("V5","Measured multi-layer detection / statistical TTD","Use real broker and gateway denials; warm statistical baseline then controlled rate change")
    pending("V6","Revocation and recovery","Manual approved rehearsal; see docs")
    pending("V7","Restart and second-host portability","Manual isolated test; preserve all volumes")
    pending("V3","Visual UI and physical hardware","Manually compare readings; hardware not included")
def main():
    p=argparse.ArgumentParser();p.add_argument("--runtime",action="store_true");p.add_argument("--negative",action="store_true");a=p.parse_args()
    static()
    if a.runtime:runtime(a.negative)
    else:pending("V1-V7","Runtime validation","Not requested")
    out=B/"local"/"validation";out.mkdir(parents=True,exist_ok=True)
    file=out/("results-"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S-%f")+".json")
    file.write_text(json.dumps(results,indent=2));print("Evidence:",file)
    sys.exit(1 if any(r["result"]=="FAIL" for r in results) else 0)
if __name__=="__main__":main()
