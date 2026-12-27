// Executed only inside Mobius container, never publishes the admin origin.
const fs = require('fs');
const crypto = require('crypto');
const conf = JSON.parse(fs.readFileSync('/app/conf.json','utf8'));
const origin = process.argv[2];
if (!/^Cpms[0-9a-f]{16}$/.test(origin || '')) throw Error('Pass PMS_AE_ORIGIN, not a secret');
const base = 'http://127.0.0.1:7579/Mobius';
async function req(method,path,who,body,ty) {
  const headers={'X-M2M-Origin':who,'X-M2M-RI':crypto.randomUUID(),'X-M2M-RVI':'3','Accept':'application/json'};
  if(body)headers['Content-Type']='application/json'+(ty?';ty='+ty:'');
  const r=await fetch(base+path,{method,headers,body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(10000)});
  return {status:r.status,rsc:r.headers.get('x-m2m-rsc'),body:await r.json().catch(()=>({}))};
}
async function ensure(path,parent,body,ty,who=conf.superUser){
  let r=await req('GET',path,conf.superUser);
  if(r.status===200 && r.rsc==='2000') return r.body;
  if(r.status!==404)throw Error('GET '+path+' '+r.status+'/'+r.rsc);
  r=await req('POST',parent,who,body,ty);
  if(r.status!==201 || r.rsc!=='2001')throw Error('CREATE '+path+' '+r.status+'/'+r.rsc);
  return r.body;
}
(async()=>{
  const ae=await ensure('/plant01','',{'m2m:ae':{rn:'plant01',api:'Nplant01',rr:false,srv:['3']}},2,origin);
  if(ae['m2m:ae']?.aei!==origin)throw Error('Existing AE identity mismatch; use correct deployment state');
  const p=await ensure('/acp-telemetry','',{'m2m:acp':{rn:'acp-telemetry',pv:{acr:[{acor:[origin],acop:3}]},pvs:{acr:[{acor:[conf.superUser],acop:63}]}}},1);
  const acp=p['m2m:acp'];
  if(!acp?.ri || JSON.stringify(acp.pv?.acr?.[0]?.acor)!==JSON.stringify([origin]) || Number(acp.pv?.acr?.[0]?.acop)!==3)throw Error('Existing ACP differs');
  const cnt=await ensure('/plant01/telemetry','/plant01',{'m2m:cnt':{rn:'telemetry',mni:1000,acpi:[acp.ri]}},3);
  if(!cnt['m2m:cnt']?.acpi?.includes(acp.ri))throw Error('Container ACP missing or different');
  const denied=await req('GET','/plant01/telemetry','Cunauthorized-pms');
  if(denied.status!==403)throw Error('ACP negative check did not deny: '+denied.status);
  console.log('MOBIUS_RESOURCES_READY; unauthorized origin denied');
})().catch(e=>{console.error(e.message);process.exitCode=1});
