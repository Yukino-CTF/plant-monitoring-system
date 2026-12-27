'use strict';
const fs=require('fs');
const https=require('https');
const crypto=require('crypto');
const Ajv=require('/opt/pms/node_modules/ajv/dist/2020').default;
const validateSchema=new Ajv({strict:true,allErrors:true}).compile(JSON.parse(fs.readFileSync('/data/telemetry.schema.json')));
const token=process.env.PMS_INFLUX_WRITE_TOKEN;
const origin=process.env.PMS_AE_ORIGIN;
if(!token||token==='NOT_PROVISIONED'||!origin)throw Error('Run provisioning before starting Node-RED');
const tls={ca:fs.readFileSync('/pki/ca.crt'),cert:fs.readFileSync('/pki/nodered.crt'),key:fs.readFileSync('/pki/nodered.key'),rejectUnauthorized:true};
function validate(payload){
 const p=Buffer.isBuffer(payload)?JSON.parse(payload.toString()):typeof payload==='string'?JSON.parse(payload):payload;
 if(!validateSchema(p))throw Error('Schema validation failed');
 return p;
}
const escapeTag=x=>String(x).replace(/[\r\n]/g,' ').replace(/[ ,=\\]/g,'\\$&');
const field=x=>JSON.stringify(String(x).replace(/[\r\n]/g,' ').slice(0,500));
async function write(line){
 const r=await fetch('http://influxdb:8086/api/v2/write?org=grp3&bucket=security&precision=ms',{method:'POST',headers:{Authorization:'Token '+token,'Content-Type':'text/plain'},body:line,signal:AbortSignal.timeout(5000)});
 if(r.status!==204)throw Error('Influx HTTP '+r.status);
}
function post(p){
 return new Promise((resolve,reject)=>{
 const body=JSON.stringify({'m2m:cin':{con:JSON.stringify(p)}});
 const req=https.request('https://gateway:8443/Mobius/plant01/telemetry',{...tls,method:'POST',headers:{'X-M2M-Origin':origin,'X-M2M-RI':crypto.randomUUID(),'X-M2M-RVI':'3','Content-Type':'application/json;ty=4','Content-Length':Buffer.byteLength(body)}},res=>{
 res.resume();res.on('end',()=>{const r={status:res.statusCode,rsc:String(res.headers['x-m2m-rsc']||'')};if(r.status===201&&r.rsc==='2001')resolve(r);else reject(Error('Mobius '+r.status+'/'+r.rsc));});res.on('error',reject);
 });req.setTimeout(10000,()=>req.destroy(Error('Gateway timeout')));req.on('error',reject);req.end(body);
 });
}
async function ingest(p){p=validate(p);const r=await post(p);await write('plant_telemetry,device=plant01 soil_moisture='+p.soil_moisture+',pump_status='+p.pump_status+',device_ts='+p.ts+'i');return {...r,device:p.device,ts:p.ts};}
async function event(e,ts){await write('secevents,type='+escapeTag(e.type)+',source='+escapeTag(e.source||'unknown')+',identity='+escapeTag(e.identity||'none')+' count=1i,detail='+field(e.detail||'')+',event_ts='+Math.floor(Number.isFinite(ts)?ts:Date.now()/1000)+'i');}
async function alert(a){await write('alerts,severity='+escapeTag(a.severity)+',rule='+escapeTag(a.rule)+',source='+escapeTag(a.source||'unknown')+' count=1i,detail='+field(a.detail||''));}
async function rate(p){if(p.device!=='plant01'||!Number.isInteger(p.rate)||p.rate<0)throw Error('Bad rate');await write('rates,device=plant01 rate='+p.rate+'i');}
module.exports={validate,ingest,event,alert,rate};
