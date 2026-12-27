"""Read-only health/functional checks plus opt-in controlled local negative probes.
Results are evidence only when actually executed; no fabricated PASS."""
import argparse, ast, csv, datetime, json, os, socket, ssl, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
B=ROOT/"subsystem-b"
results=[]
def check(gate,name,fn):
    try:
        detail=fn()
        results.append(dict(gate=gate,test=name,result="PASS",detail=str(detail or "")))
    except Exception as e:
        detail=type(e).__name__
        if isinstance(e, AssertionError):
            detail += ": " + str(e)
        elif isinstance(e, SyntaxError):
            detail += f": {Path(e.filename or 'unknown').name}:{e.lineno} {e.msg}"
        results.append(dict(gate=gate,test=name,result="FAIL",detail=detail))
    print(results[-1]["result"],gate,name,(" — "+results[-1]["detail"]) if results[-1]["detail"] else "")
def pending(gate,name,detail):
    results.append(dict(gate=gate,test=name,result="NOT_RUN",detail=detail));print("NOT_RUN",gate,name)
def need(cond,msg="assertion failed"):
    if not cond:raise AssertionError(msg)
def static():
    def py():
        paths=list((B/"scripts").glob("*.py"))+list((B/"simulator").glob("*.py"))+list((B/"logshipper").glob("*.py"))+[Path(__file__)]
        for p in paths:ast.parse(p.read_bytes(),filename=str(p))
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
    def flux(query,token):
        return requests.post(influx+"/api/v2/query",params={"org":"grp3"},
             headers={"Authorization":"Token "+token,"Accept":"application/csv","Content-Type":"application/vnd.flux"},data=query,timeout=12)
    def csv_rows(raw):
        reader=csv.reader(raw.splitlines());header=None;rows=[]
        for row in reader:
            if not row or not any(row):header=None;continue
            if row[0].startswith("#"):continue
            if "error" in row and "reference" in row:
                raise AssertionError("Flux returned an error table")
            if "_value" in row and ("_field" in row or "table" in row):
                header=row;continue
            if header and len(row)==len(header):rows.append(dict(zip(header,row)))
        return rows
    def authquery(query):
        r=flux(query,env["INFLUX_TOKEN"])
        need(r.status_code==200,f"admin Flux HTTP {r.status_code}")
        return r.text
    def query_rows(measurement,field):
        text=authquery('from(bucket:"security") |> range(start:-5m) |> filter(fn:(r)=>r._measurement=="'+measurement+'" and r._field=="'+field+'") |> last()')
        return [r for r in csv_rows(text) if r.get("_value") is not None]
    def latest():
        script="""const fs=require('fs'),https=require('https'),crypto=require('crypto');const r=https.get('https://gateway:8443/Mobius/plant01/telemetry/la',{ca:fs.readFileSync('/pki/ca.crt'),cert:fs.readFileSync('/pki/nodered.crt'),key:fs.readFileSync('/pki/nodered.key'),headers:{'X-M2M-Origin':process.env.PMS_AE_ORIGIN,'X-M2M-RI':crypto.randomUUID(),'X-M2M-RVI':'3'}},res=>{let s='';res.on('data',x=>s+=x);res.on('end',()=>{const status=res.statusCode,rsc=String(res.headers['x-m2m-rsc']||'');if(status!==200||rsc!=='2000'){console.log(JSON.stringify({status,rsc}));return;}try{let con=JSON.parse(s)['m2m:cin'].con;for(let i=0;i<2&&typeof con==='string';i++)con=JSON.parse(con);console.log(JSON.stringify({status,rsc,plant:{device:con.device,ts:con.ts,soil_moisture:con.soil_moisture,pump_status:con.pump_status}}));}catch{console.log(JSON.stringify({status,rsc,decode_error:true}));}});});r.on('error',e=>console.log(JSON.stringify({transport_error:String(e.code||'ERROR')})));r.setTimeout(8000,()=>r.destroy());"""
        res=json.loads(compose("exec","-T","nodered","node","-e",script))
        if res.get("transport_error"):raise AssertionError("gateway transport failed")
        status=res.get("status");rsc=res.get("rsc")
        need(status==200 and rsc=="2000",f"latest retrieval HTTP {status if isinstance(status,int) else 'unknown'}, RSC {rsc if str(rsc).isdigit() else 'unknown'}")
        need(not res.get("decode_error"),"CIN content decode failed")
        p=res.get("plant",{})
        need(p.get("device")=="plant01","unexpected device")
        need(isinstance(p.get("ts"),int) and abs(time.time()-p["ts"])<120,"missing or stale device timestamp")
        need(type(p.get("pump_status")) is bool and isinstance(p.get("soil_moisture"),(int,float)),"unexpected telemetry field types")
        return p
    latest_record={}
    def retrieve():
        latest_record.update(latest())
        return "HTTP 200/RSC 2000; fresh CIN decoded"
    check("V2/V3","mTLS latest retrieval",retrieve)
    def end_to_end():
        need(bool(latest_record),"latest retrieval did not pass")
        p=latest_record
        base='from(bucket:"security") |> range(start:-5m) |> filter(fn:(r)=>r._measurement=="plant_telemetry" and r.device=="plant01")'
        for attempt in range(4):
            by={}
            for name in ("device_ts","soil_moisture","pump_status"):
                rows=csv_rows(authquery(base+' |> filter(fn:(r)=>r._field=="'+name+'")'))
                by[name]={r["_time"]:r["_value"] for r in rows if r.get("_time") and r.get("_value") is not None}
            for t,v in by["device_ts"].items():
                if v!=str(p["ts"]) or t not in by["soil_moisture"] or t not in by["pump_status"]:continue
                if abs(float(by["soil_moisture"][t])-p["soil_moisture"])<.0001 and by["pump_status"][t].lower()==str(p["pump_status"]).lower():
                    return "matching device timestamp, moisture and pump state in both stores; device_ts="+str(p["ts"])
            if attempt<3:time.sleep(1)
        raise AssertionError("no matching timestamp and field values in InfluxDB")
    check("V3","Correlated Mobius and InfluxDB telemetry",end_to_end)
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
        hdr={"Authorization":"Token "+env["INFLUX_TOKEN"]}
        orgs=requests.get(influx+"/api/v2/orgs",params={"org":"grp3"},headers=hdr,timeout=10)
        need(orgs.status_code==200,"cannot inspect org")
        org=orgs.json()["orgs"][0]["id"]
        buckets=requests.get(influx+"/api/v2/buckets",params={"orgID":org,"name":"security"},headers=hdr,timeout=10)
        need(buckets.status_code==200,"cannot inspect bucket")
        bucket=buckets.json()["buckets"][0]["id"]
        a=requests.get(influx+"/api/v2/authorizations",params={"orgID":org},headers=hdr,timeout=10)
        need(a.status_code==200,"cannot inspect authorization metadata")
        matches=[x for x in a.json().get("authorizations",[]) if x.get("token")==env["PMS_INFLUX_WRITE_TOKEN"]]
        need(len(matches)==1,"cannot identify exact writer authorization")
        auth=matches[0];permissions=auth.get("permissions",[])
        need(auth.get("status")=="active" and len(permissions)==1,"writer not active or has unexpected permissions")
        perm=permissions[0];resource=perm.get("resource",{})
        need(perm.get("action")=="write" and resource.get("type")=="buckets" and resource.get("id")==bucket,"writer not limited to expected bucket write")
        query='from(bucket:"security") |> range(start:-5m) |> filter(fn:(r)=>r._measurement=="plant_telemetry" and r._field=="soil_moisture") |> last()'
        need(bool(csv_rows(authquery(query))),"positive control has no recent plant data")
        r=flux(query,env["PMS_INFLUX_WRITE_TOKEN"])
        if r.status_code in (401,403):return f"exact write-only scope; read rejected HTTP {r.status_code}"
        if r.status_code==200:
            try:rows=csv_rows(r.text)
            except AssertionError:
                need(any(s in r.text.lower() for s in ("unauthorized","not authorized","permission denied","forbidden")),"unexpected Flux error")
                return "exact write-only scope; explicit query authorization error"
            need(not rows,"writer unexpectedly read protected telemetry")
            need(not r.text.strip() or "table" in r.text or "#datatype" in r.text,"unexpected response, not identifiable CSV")
            return "exact write-only scope; HTTP 200 but no protected rows visible (admin positive control nonempty)"
        if r.status_code==400 and any(s in r.text.lower() for s in ("unauthorized","not authorized","permission denied","forbidden")):
            return "exact write-only scope; explicit authorization error HTTP 400"
        raise AssertionError(f"unexpected writer query HTTP {r.status_code}")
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
            # TLS 1.2 forces certificate rejection during the handshake;
            # prove the same endpoint/protocol succeeds with a valid client first.
            def tls_context(with_cert):
                ctx=ssl.create_default_context(cafile=str(B/"pki/plant01/ca.crt"))
                ctx.minimum_version=ssl.TLSVersion.TLSv1_2
                ctx.maximum_version=ssl.TLSVersion.TLSv1_2
                if with_cert:
                    ctx.load_cert_chain(str(B/"pki/plant01/plant01.crt"),str(B/"pki/plant01/plant01.key"))
                return ctx
            addr=("127.0.0.1",int(env["PMS_MQTT_PORT"]))
            try:
                with socket.create_connection(addr,timeout=8) as sock:
                    with tls_context(True).wrap_socket(sock,server_hostname="127.0.0.1"):pass
            except (OSError,ssl.SSLError):
                raise AssertionError("valid TLS 1.2 positive control failed")
            try:
                with socket.create_connection(addr,timeout=8) as sock:
                    with tls_context(False).wrap_socket(sock,server_hostname="127.0.0.1"):pass
            except ssl.SSLError as e:
                reason=str(e.reason or "")
                need("ALERT" in reason and any(x in reason for x in ("HANDSHAKE_FAILURE","CERTIFICATE_REQUIRED","BAD_CERTIFICATE","UNKNOWN_CA")),"unexpected TLS failure reason")
                return "valid TLS 1.2 handshake succeeded; missing cert rejected: "+reason
            raise AssertionError("missing-cert TLS 1.2 handshake was not explicitly rejected")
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
                rows=csv_rows(raw)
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
