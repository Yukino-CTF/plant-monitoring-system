"""Staged deployment; never resets volumes or prints secrets."""
from pathlib import Path
import subprocess, sys, time
import requests
ROOT=Path(__file__).resolve().parents[1]
def run(*args):
    subprocess.run(args,cwd=ROOT,check=True)
def dc(*args):run("docker","compose",*args)
def main():
    env=dict(x.split("=",1) for x in (ROOT/".env").read_text().splitlines() if "=" in x and not x.startswith("#"))
    dc("config","--quiet")
    dc("up","-d","--build","mysql","mobius","mosquitto","influxdb","grafana","monitoring_proxy")
    run(sys.executable,str(ROOT/"scripts/provision_influx.py"))
    for i in range(30):
        probe=subprocess.run(["docker","compose","exec","-T","mobius","node","-e",
            "fetch('http://127.0.0.1:7579/Mobius').then(r=>{if(r.status>=500)process.exit(1)}).catch(()=>process.exit(1))"],
            cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if probe.returncode==0:break
        time.sleep(4)
    else:raise SystemExit("Mobius not ready; inspect logs locally")
    dc("exec","-T","mobius","node","/app/pms-migrate-origin.js")
    dc("exec","-T","mobius","node","/app/pms-provision.js",env["PMS_AE_ORIGIN"])
    run(sys.executable,str(ROOT/"scripts/bootstrap.py"),"lock-platform")
    dc("restart","mobius")
    dc("up","-d","--build","gateway","nodered","logshipper")
    print("STACK_STARTED; verify all gates before claiming operational.")
if __name__=="__main__":main()
