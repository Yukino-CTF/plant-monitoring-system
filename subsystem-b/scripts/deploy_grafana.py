"""UniKL IoT PMS deployment â€” local Grafana 11.2 / InfluxDB 2.7 deployment.
Run from D:\\iot-lab\\lab7. Requires Python requests. Never prints credentials.
Commands: check, deploy, verify. Existing managed dashboard is preserved unless
--replace-dashboard is passed. No deletes, service restarts or network changes.
"""
import argparse
import csv
import getpass
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT
EVIDENCE = ROOT / 'local' / 'grafana-evidence'
BACKUP = ROOT / 'local' / 'grafana-backup'
LOCAL_ENV = dict(x.split('=',1) for x in (ROOT/'.env').read_text().splitlines() if '=' in x and not x.startswith('#')) if (ROOT/'.env').exists() else {}
GRAFANA = os.getenv('PMS_GRAFANA_URL', 'http://127.0.0.1:'+LOCAL_ENV.get('PMS_GRAFANA_PORT','13001'))
INFLUX = os.getenv('PMS_INFLUX_URL', 'http://127.0.0.1:'+LOCAL_ENV.get('PMS_INFLUX_PORT','18086'))
DS_URL = 'http://influxdb:8086'
ORG = 'grp3'
BUCKET = 'security'
ADMIN = 'secadmin'
DS_NAME = 'PMS - Security InfluxDB'
DS_UID = 'pms-security-influxdb'
DASH_UID = 'pms-iot-security-centre'
DASH_TITLE = 'PMS IoT Security Centre'
TOKEN_NAME = 'pms-grafana-reader-scoped'

class LabError(Exception):
    pass


def secret(name, prompt, force_prompt=False):
    if force_prompt:
        value = getpass.getpass(prompt)
        if not value:
            raise LabError(f'{name} is missing')
        return value
    value = os.environ.get(name)
    if not value and (LAB / '.env').is_file():
        for line in (LAB / '.env').read_text(encoding='utf-8-sig').splitlines():
            key, sep, raw = line.strip().partition('=')
            if sep and key.strip() == name:
                raw = raw.strip()
                # Only read straightforward literal values. Prompt on ambiguous syntax.
                if raw[:1] in ('"', "'") and raw[-1:] == raw[:1]:
                    raw = raw[1:-1]
                elif ' #' in raw:
                    raw = raw.split(' #', 1)[0].rstrip()
                if '$' not in raw and '\\' not in raw:
                    value = raw
                break
    if not value:
        value = getpass.getpass(prompt)
    if not value:
        raise LabError(f'{name} is missing')
    return value


def session(auth=None, token=None):
    s = requests.Session()
    s.trust_env = False
    s.auth = auth
    s.headers.update({'Accept': 'application/json'})
    if token:
        s.headers['Authorization'] = 'Token ' + token
    return s


def api(s, base, method, path, *, allowed=(200,), **kwargs):
    r = s.request(method, base + path, timeout=35, allow_redirects=False, **kwargs)
    if r.status_code not in allowed:
        # Deliberately omit response body: it might contain sensitive values.
        raise LabError(f'{method} {path} -> HTTP {r.status_code}')
    if r.status_code == 404:
        return None
    if not r.content:
        return {}
    return r.json()


def g(s, method, path, **kw):
    return api(s, GRAFANA, method, path, **kw)


def i(s, method, path, **kw):
    return api(s, INFLUX, method, path, **kw)


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding='utf-8')


def preflight(gs, ins):
    gh = g(gs, 'GET', '/api/health')
    ih = i(ins, 'GET', '/health', allowed=(200,))
    if gh.get('database') != 'ok' or ih.get('status') != 'pass':
        raise LabError('Grafana or InfluxDB health check failed')
    print('GRAFANA_HEALTH_OK', gh.get('version'))
    print('INFLUXDB_HEALTH_OK', ih.get('version'))
    user = g(gs, 'GET', '/api/user')
    org = g(gs, 'GET', '/api/org')
    if not user.get('isGrafanaAdmin') or user.get('login') != ADMIN:
        raise LabError('secadmin must be a Grafana server administrator')
    users = g(gs, 'GET', '/api/org/users')
    if not any(u.get('login') == ADMIN and u.get('role') == 'Admin' for u in users):
        raise LabError('secadmin must be Admin of the current Grafana organization')
    orgs = i(ins, 'GET', '/api/v2/orgs', params={'org': ORG})['orgs']
    found = [x for x in orgs if x['name'] == ORG]
    if len(found) != 1:
        raise LabError('Expected exactly one InfluxDB organization grp3')
    oid = found[0]['id']
    buckets = i(ins, 'GET', '/api/v2/buckets', params={'orgID': oid, 'name': BUCKET})['buckets']
    found = [x for x in buckets if x['name'] == BUCKET and x['orgID'] == oid]
    if len(found) != 1:
        raise LabError('Expected security bucket in grp3')
    # Read-only capability check for token management.
    i(ins, 'GET', '/api/v2/authorizations', params={'orgID': oid})
    print('ADMIN_AND_BUCKET_OK', 'Grafana org:', org['id'], 'InfluxDB:', ORG + '/' + BUCKET)
    return org['id'], oid, found[0]['id']


def lookup_user(gs, login):
    return g(gs, 'GET', '/api/users/lookup', params={'loginOrEmail': login}, allowed=(200,404))


def find_ds(gs):
    sources = g(gs, 'GET', '/api/datasources')
    matches = [d for d in sources if d.get('name') == DS_NAME or d.get('uid') == DS_UID]
    if not matches:
        return None
    if len(matches) != 1:
        raise LabError('Conflicting data source name/UID; no changes made to data sources')
    d = g(gs, 'GET', '/api/datasources/uid/' + quote(matches[0]['uid'], safe=''))
    j = d.get('jsonData', {})
    if (d.get('name') != DS_NAME or d.get('type') != 'influxdb'
            or d.get('url', '').rstrip('/') != DS_URL
            or j.get('organization') != ORG or j.get('defaultBucket') != BUCKET
            or j.get('version') != 'Flux' or d.get('readOnly')):
        raise LabError('Existing data source has different settings or is provisioned; inspect manually')
    return d


def find_dash(gs):
    result = g(gs, 'GET', '/api/dashboards/uid/' + DASH_UID, allowed=(200,404))
    if result and result['dashboard'].get('title') != DASH_TITLE:
        raise LabError('Dashboard UID collision: existing dashboard not modified')
    matches = g(gs, 'GET', '/api/search', params={'query': DASH_TITLE, 'type':'dash-db'})
    if any(d.get('title') == DASH_TITLE and d.get('uid') != DASH_UID for d in matches):
        raise LabError('A dashboard with the same title already exists under another UID; inspect manually')
    return result


def token_record(ins, oid, bid, create=False):
    auths = i(ins, 'GET', '/api/v2/authorizations', params={'orgID': oid})['authorizations']
    matches = [a for a in auths if a.get('description') == TOKEN_NAME and a.get('status') == 'active']
    def valid(a):
        p = a.get('permissions', [])
        return (len(p) == 1 and p[0].get('action') == 'read'
                and p[0].get('resource', {}).get('type') == 'buckets'
                and p[0].get('resource', {}).get('id') == bid)
    if matches:
        if len(matches) != 1 or not valid(matches[0]):
            raise LabError('Existing Grafana-reader authorization is ambiguous or has unexpected scope')
        return matches[0]
    if not create:
        raise LabError('Grafana read-only token does not exist')
    a = i(ins, 'POST', '/api/v2/authorizations', allowed=(201,), json={
        'orgID': oid, 'description': TOKEN_NAME, 'status':'active',
        'permissions':[{'action':'read','resource':{'type':'buckets','id':bid,'orgID':oid}}]})
    if not valid(a):
        raise LabError('Unexpected permissions returned by InfluxDB')
    print('READ_ONLY_TOKEN_CREATED')
    return a


def deploy_ds(gs, ins, oid, bid, current):
    record = token_record(ins, oid, bid, create=True)
    token = record.get('token')
    if not token:
        raise LabError('Reader token value is unavailable; existing authorization retained')
    uid = current['uid'] if current else DS_UID
    body = {'name':DS_NAME,'uid':uid,'type':'influxdb','access':'proxy',
            'url':DS_URL,'basicAuth':False,'isDefault':bool(current and current.get('isDefault')),
            'jsonData':{'version':'Flux','organization':ORG,'defaultBucket':BUCKET,'timeInterval':'1m'},
            'secureJsonData':{'token':token}}
    if current:
        # Only update the known compatible data source. Keep its identity/default status.
        g(gs, 'PUT', '/api/datasources/uid/' + quote(uid,safe=''), json=body)
    else:
        g(gs, 'POST', '/api/datasources', allowed=(200,201), json=body)
    print('DATASOURCE_PROVISIONED', uid)
    return uid


def inventory():
    rows = []
    for folder in sorted((ROOT/'pki').glob('*')):
        for f in sorted(folder.glob('*.crt')):
            try:
                c = ssl._ssl._test_decode_cert(str(f))
                t = datetime.fromtimestamp(ssl.cert_time_to_seconds(c['notAfter']), timezone.utc)
                rows.append({'certificate':f.name,'location':str(folder.relative_to(ROOT)),
                             'expiry_utc':t.isoformat(),'days_remaining':(t-datetime.now(timezone.utc)).days})
            except (ValueError, OSError, ssl.SSLError, AttributeError):
                print('CERTIFICATE_READ_WARNING', f.name)
    if not rows:
        raise LabError('No readable public PEM certificates found in expected PKI folders')
    return sorted(rows, key=lambda r:r['days_remaining'])


def certificate_text(rows):
    lines = ['Public certificate inventory (static). As of ' + datetime.now(timezone.utc).strftime('%Y-%m-%d UTC'),
             '', '| Certificate | Location | Expires (UTC) | Days remaining |','|---|---|---|---:|']
    for r in rows:
        lines.append(f"| {r['certificate']} | {r['location']} | {r['expiry_utc'][:10]} | {r['days_remaining']} |")
    return '\n'.join(lines)

RANGE = '    |> range(start: v.timeRangeStart, stop: v.timeRangeStop)\n'
BASE = 'from(bucket: "security")\n'
Q_AUTH = BASE + RANGE + '''    |> filter(fn: (r) => r._measurement == "secevents" and r._field == "count")
    |> filter(fn: (r) => r.type =~ /fail|invalid|no_client_cert|mismatch|denied/)
    |> group(columns: ["type"])
    |> aggregateWindow(every: 1m, fn: sum, createEmpty: false)'''
Q_DENY = BASE + RANGE + '''    |> filter(fn: (r) => r._measurement == "secevents" and r._field == "count")
    |> filter(fn: (r) => r.type == "mqtt_acl_deny" or r.type == "cse_denied")
    |> group(columns: ["identity"])
    |> sum()
    |> keep(columns: ["identity", "_value"])
    |> group()
    |> rename(columns: {_value: "Denials"})'''
Q_ALERT = BASE + RANGE + '''    |> filter(fn: (r) => r._measurement == "alerts" and r._field == "detail")
    |> group()
    |> sort(columns: ["_time"], desc: true)
    |> limit(n: 20)
    |> keep(columns: ["_time", "severity", "rule", "source", "_value"])
    |> rename(columns: {_time: "Time", _value: "Detail"})'''
Q_RATE = BASE + RANGE + '''    |> filter(fn: (r) => r._measurement == "rates" and r._field == "rate")
    |> group(columns: ["device"])'''
Q_DEVICE = BASE + '''    |> range(start: -7d)
    |> filter(fn: (r) => r._measurement == "rates" and r._field == "rate")
    |> filter(fn: (r) => r._value > 0)
    |> group(columns: ["device"])
    |> last()
    |> keep(columns: ["device", "_time"])
    |> group()
    |> rename(columns: {device: "Device", _time: "Last Active Window"})'''


def dashboard(uid, rows):
    ds = {'type':'influxdb','uid':uid}
    def panel(n, title, typ, pos, query, desc, options=None, unit='short', overrides=None):
        x,y,w,h = pos
        defaults = {'unit':unit}
        if typ in ('timeseries','barchart'):
            defaults.update({'min':0,'color':{'mode':'palette-classic'}})
        if typ == 'timeseries':
            defaults['custom'] = {'drawStyle':'line','lineWidth':2,'showPoints':'auto','spanNulls':False,'fillOpacity':10}
        return {'id':n,'title':title,'type':typ,'description':desc,'gridPos':{'x':x,'y':y,'w':w,'h':h},
                'datasource':ds,'targets':[{'refId':'A','datasource':ds,'query':query}],
                'fieldConfig':{'defaults':defaults,'overrides':overrides or []},'options':options or {}}
    legend = {'legend':{'showLegend':True,'displayMode':'list','placement':'bottom'},'tooltip':{'mode':'multi','sort':'none'}}
    severity = [{'matcher':{'id':'byName','options':'severity'},'properties':[
        {'id':'mappings','value':[{'type':'value','options':{'critical':{'text':'CRITICAL','color':'red'},'high':{'text':'HIGH','color':'orange'},'medium':{'text':'MEDIUM','color':'yellow'},'low':{'text':'LOW','color':'green'}}}]},
        {'id':'custom.cellOptions','value':{'type':'color-text'}}]}]
    panels = [
        panel(1,'Authentication Failures per Minute','timeseries',(0,0,12,8),Q_AUTH,'Failure counts by event type; sparse windows may have gaps.',legend),
        panel(2,'Access Denials by Identity','barchart',(12,0,12,8),Q_DENY,'MQTT ACL and oneM2M ACP denials.',{'xField':'identity','orientation':'horizontal','legend':{'showLegend':False},'tooltip':{'mode':'single'}}),
        panel(3,'Recent Security Alerts','table',(0,8,24,10),Q_ALERT,'Latest 20 alerts in the dashboard range. Synthetic tests are labeled.',{'showHeader':True},overrides=severity),
        panel(4,'Message Rate per Device','timeseries',(0,18,24,8),Q_RATE,'Messages per 30-second window; approximately 3 per window under normal conditions.',legend,unit='suffix: msg/30s'),
        panel(5,'Device Inventory','table',(0,26,10,10),Q_DEVICE,'Last non-zero 30-second window; approximate last seen, not exact packet time.',{'showHeader':True}),
        {'id':6,'title':'Certificate Expiry Inventory','type':'text','description':'Static inventory of local public certificate files; refresh after renewal.',
         'gridPos':{'x':10,'y':26,'w':14,'h':10},'options':{'mode':'markdown','content':certificate_text(rows)},'fieldConfig':{'defaults':{},'overrides':[]}}
    ]
    return {'id':None,'uid':DASH_UID,'title':DASH_TITLE,'tags':['iot','security','lab7','grp3'],
            'timezone':'Asia/Kuala_Lumpur','schemaVersion':39,'version':0,'refresh':'10s',
            'time':{'from':'now-24h','to':'now'},'editable':True,'panels':panels}


def deploy_dash(gs, uid, rows, current, replace):
    model = dashboard(uid, rows)
    if current and not replace:
        print('DASHBOARD_EXISTS_PRESERVED (use --replace-dashboard to regenerate)')
        return
    if current:
        BACKUP.mkdir(parents=True,exist_ok=True)
        save(BACKUP/('dashboard-before-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.json'),current['dashboard'])
        model['id'] = current['dashboard']['id']
        model['version'] = current['dashboard']['version']
    payload = {'dashboard':model,'overwrite':False,'message':'PMS deployment dashboard automation'}
    if current and current.get('meta',{}).get('folderUid'):
        payload['folderUid'] = current['meta']['folderUid']
    g(gs,'POST','/api/dashboards/db',allowed=(200,201),json=payload)
    print('DASHBOARD_DEPLOYED', DASH_TITLE)


def get_password(login):
    p = getpass.getpass(f'New password for {login} (min 12 characters): ')
    if len(p) < 12:
        raise LabError('Password must have at least 12 characters')
    if p != getpass.getpass('Confirm password: '):
        raise LabError('Passwords do not match')
    return p


def ensure_viewers(gs, graf_org):
    new_passwords = set()
    for login, name in [('operator','Security Operator'),('auditor','Security Auditor')]:
        u = lookup_user(gs,login)
        created = u is None
        if created:
            p = get_password(login)
            if p in new_passwords or p == gs.auth[1]:
                raise LabError('Use a unique password for each account')
            new_passwords.add(p)
            g(gs,'POST','/api/admin/users',allowed=(200,201),json={
                'name':name,'login':login,'email':login+'@grp3.invalid','password':p,'OrgId':graf_org})
            u = lookup_user(gs,login)
        if not u or u.get('login') != login or u.get('isGrafanaAdmin') or u.get('isDisabled'):
            raise LabError(f'Unexpected account state for {login}; not changing privileges')
        members = g(gs,'GET','/api/org/users')
        member = next((m for m in members if str(m.get('userId')) == str(u['id'])),None)
        if not member:
            g(gs,'POST','/api/org/users',allowed=(200,201),json={'loginOrEmail':login,'role':'Viewer'})
        elif member.get('role') != 'Viewer':
            if not created:
                raise LabError(f'Existing {login} has non-Viewer role; no automatic downgrade')
            g(gs,'PATCH','/api/org/users/'+str(u['id']),json={'role':'Viewer'})
        print('VIEWER_PROVISIONED',login)


def verify(gs,ins,oid,bid,rows=None):
    record = token_record(ins,oid,bid)
    d = find_ds(gs)
    dash = find_dash(gs)
    if not d or not dash:
        raise LabError('Data source or dashboard not deployed')
    uid = d['uid']
    if not d.get('secureJsonFields',{}).get('token'):
        raise LabError('Grafana data source does not report a stored token')
    # Direct read with the exact scoped token, then query through Grafana.
    tok = record.get('token')
    if not tok:
        raise LabError('Cannot verify reader token value from InfluxDB')
    reader = session(token=tok)
    response = reader.post(INFLUX+'/api/v2/query',params={'org':ORG},
        json={'query':BASE+'    |> range(start: -24h)\n    |> filter(fn: (r) => r._measurement == "rates" and r._field == "rate")\n    |> limit(n:1)'},
        headers={'Accept':'application/csv'},timeout=35,allow_redirects=False)
    if response.status_code != 200:
        raise LabError(f'InfluxDB reader query HTTP {response.status_code}')
    print('INFLUXDB_READER_QUERY_OK')
    # Health check plus the actual five Flux panel queries.
    health = g(gs,'GET','/api/datasources/uid/'+quote(uid,safe='')+'/health',allowed=(200,404))
    if health and str(health.get('status','')).upper() not in ('OK','SUCCESS'):
        raise LabError('Grafana data source health reports failure')
    if health:
        print('GRAFANA_DATASOURCE_HEALTH_OK')
    model = dash['dashboard']
    if len(model.get('panels',[])) != 6 or {p.get('title') for p in model['panels']} != {p['title'] for p in dashboard(uid,[])['panels']}:
        raise LabError('Expected six Lab 7 dashboard panels; inspect existing dashboard')
    checks = []
    for p in model['panels']:
        if p['type'] == 'text':
            continue
        targets = p.get('targets',[])
        if not targets or not targets[0].get('query') or targets[0].get('datasource',{}).get('uid') != uid:
            raise LabError('Unexpected target configuration for '+p['title'])
        q = dict(targets[0],intervalMs=60000,maxDataPoints=1500)
        result = g(gs,'POST','/api/ds/query',json={'from':'now-24h','to':'now','queries':[q]})
        a = result.get('results',{}).get(q['refId'])
        if not a or a.get('error') or int(a.get('status',200)) >= 400:
            raise LabError('Grafana panel query failed: '+p['title'])
        frames = a.get('frames',[])
        n = sum(len(f.get('data',{}).get('values',[[]])[0]) for f in frames if f.get('data',{}).get('values'))
        checks.append({'panel':p['title'],'query':'OK','rows':n})
        print('PANEL_QUERY_OK',p['title'],'rows:',n)
        if not n:
            print('NO_ROWS_IN_TIME_RANGE',p['title'])
    roles = []
    members = g(gs,'GET','/api/org/users')
    for login in ('secadmin','operator','auditor'):
        u = lookup_user(gs,login)
        m = next((m for m in members if m.get('login')==login),None)
        expected = 'Admin' if login==ADMIN else 'Viewer'
        if not u or not m or m.get('role')!=expected or bool(u.get('isGrafanaAdmin'))!=(login==ADMIN) or u.get('isDisabled'):
            raise LabError('RBAC verification failed for '+login)
        roles.append({'login':login,'role':expected,'serverAdmin':bool(u.get('isGrafanaAdmin'))})
        print('RBAC_OK',login,expected)
    # Report other Admins, without changing unrelated accounts.
    extra = [m['login'] for m in members if m.get('role')=='Admin' and m.get('login')!=ADMIN]
    if extra:
        print('REVIEW_OTHER_ORG_ADMINS',', '.join(extra))
    EVIDENCE.mkdir(parents=True,exist_ok=True)
    save(EVIDENCE/'D14_security_dashboard.json',model)
    save(EVIDENCE/'D18_automation_verification.json',{'data_source':{'uid':uid,'name':DS_NAME,'url':DS_URL,'org':ORG,'bucket':BUCKET,'token_configured':True},'token_permissions':[{'action':'read','type':'buckets','bucket':BUCKET}],'panels':checks,'roles':roles,'other_org_admins':extra,'manual_viewer_tests':'pending'})
    if rows is None:
        rows=inventory()
    with (EVIDENCE/'D16_certificate_inventory.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=['certificate','location','expiry_utc','days_remaining'])
        w.writeheader();w.writerows(rows)
    print('EVIDENCE_EXPORTED',EVIDENCE)
    print('PART_D_API_VERIFIED (manual dashboard and Viewer tests still required)')
    print(GRAFANA+'/d/'+DASH_UID)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['check','deploy','verify'])
    parser.add_argument('--replace-dashboard',action='store_true',help='Backup and regenerate existing managed dashboard')
    parser.add_argument('--prompt-credentials', action='store_true', help='Prompt locally instead of reading .env or environment variables')
    args=parser.parse_args()
    gp=secret('GRAFANA_PASSWORD','Grafana secadmin password: ',args.prompt_credentials)
    ip=secret('INFLUX_TOKEN','InfluxDB original admin token: ',args.prompt_credentials)
    with session(auth=(ADMIN,gp)) as gs, session(token=ip) as ins:
        graf_org,oid,bid=preflight(gs,ins)
        if args.action=='check':
            print('PREFLIGHT_OK (read-only; no changes made)')
            return
        if args.action=='verify':
            verify(gs,ins,oid,bid)
            return
        ds=find_ds(gs);dash=find_dash(gs);rows=inventory()
        # Check existing identities before deployment changes.
        members=g(gs,'GET','/api/org/users')
        for login in ('operator','auditor'):
            u=lookup_user(gs,login)
            if u and (u.get('isGrafanaAdmin') or u.get('isDisabled') or u.get('login')!=login):
                raise LabError('Unexpected existing user: '+login)
            if any(m.get('login')==login and m.get('role')!='Viewer' for m in members):
                raise LabError('Existing '+login+' is not Viewer; inspect manually')
        uid=deploy_ds(gs,ins,oid,bid,ds)
        deploy_dash(gs,uid,rows,dash,args.replace_dashboard)
        ensure_viewers(gs,graf_org)
        verify(gs,ins,oid,bid,rows)


if __name__=='__main__':
    try:
        main()
    except (LabError,requests.RequestException,ValueError,KeyError,OSError) as e:
        print('ERROR:',str(e) if isinstance(e,LabError) else type(e).__name__)
        sys.exit(1)
    except KeyboardInterrupt:
        print('\nStopped. Completed API operations are retained; rerun after resolving the issue.')
        sys.exit(130)

