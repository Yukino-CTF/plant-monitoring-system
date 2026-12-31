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
  const exactRule=(rules,identity,mask)=>Array.isArray(rules)&&rules.length===1 &&
    Array.isArray(rules[0].acor)&&rules[0].acor.length===1&&rules[0].acor[0]===identity&&
    Number(rules[0].acop)===mask&&!rules[0].acco;
  if(!acp?.ri || acp.rn!=='acp-telemetry' || !exactRule(acp.pv?.acr,origin,3) ||
    !exactRule(acp.pvs?.acr,conf.superUser,63))throw Error('Existing ACP differs');
  // The bundled CSE exposes short IDs in resource.ri but stores acpi as internal structured paths.
  // Only accept the exact expected policy, not arbitrary suffixes or empty/multiple attachments.
  const expectedPath='/Mobius/acp-telemetry';
  const normalizeRef=(ref)=>{
    if(typeof ref!=='string')return null;
    const absolutePrefix=conf.spId+conf.cseId+'/';
    if(ref.startsWith(absolutePrefix))ref='/'+ref.slice(absolutePrefix.length);
    else if(ref.startsWith(conf.cseId+'/Mobius/'))ref=ref.slice(conf.cseId.length);
    if(ref==='Mobius/acp-telemetry')ref='/'+ref;
    return ref;
  };
  await ensure('/plant01/telemetry','/plant01',{'m2m:cnt':{rn:'telemetry',mni:1000,acpi:[expectedPath]}},3);
  // Re-read persisted state; do not rely on create-response formatting.
  const readback=await req('GET','/plant01/telemetry',conf.superUser);
  if(readback.status!==200 || readback.rsc!=='2000')throw Error('Container readback failed');
  const cnt=readback.body['m2m:cnt'];
  const refs=cnt?.acpi;
  if(!Array.isArray(refs)||refs.length!==1||
    ![expectedPath,acp.ri].includes(normalizeRef(refs[0])))throw Error('Container ACP missing or different; no automatic overwrite');
  if(cnt.cr!==conf.superUser)throw Error('Unexpected container creator; review creator-bypass risk');
  console.log('ACP_ATTACHMENT_VERIFIED');
  const allowed=await req('GET','/plant01/telemetry',origin);
  if(allowed.status!==200||allowed.rsc!=='2000')throw Error('ACP positive check failed: '+allowed.status+'/'+allowed.rsc);
  console.log('ACP_AUTHORIZED_READ_OK');
  const denied=await req('GET','/plant01/telemetry','Cunauthorized-pms');
  if(denied.status!==403||denied.rsc!=='4103')throw Error('ACP negative check did not deny: '+denied.status+'/'+denied.rsc);
  console.log('MOBIUS_RESOURCES_READY; unauthorized origin denied');
})().catch(e=>{console.error(e.message);process.exitCode=1});
