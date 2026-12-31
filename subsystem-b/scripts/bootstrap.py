"""Local-only PMS configuration/PKI bootstrap. Run from any directory."""
import argparse
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import bcrypt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "local"
PKI = ROOT / "pki"
CONF = ROOT / "mobius" / "configuration"
LEAVES = {"mosquitto": ("server", "server"), "gateway": ("gateway", "server"),
          "nodered": ("nodered", "client"), "logshipper": ("logshipper", "client"),
          "plant01": ("plant01", "client")}

def now():
    return dt.datetime.now(dt.timezone.utc)

def write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    if os.name != "nt":
        path.chmod(mode)

def pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())

def pem_cert(c):
    return c.public_bytes(serialization.Encoding.PEM)

def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def base(subject, issuer, public, days):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(now()-dt.timedelta(minutes=5))
            .not_valid_after(now()+dt.timedelta(days=days)))

def ca():
    return (serialization.load_pem_private_key((LOCAL/"ca.key").read_bytes(), None),
            x509.load_pem_x509_certificate((LOCAL/"ca.crt").read_bytes()))

def san(value):
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value)

def issue(role):
    ca_key, ca_cert = ca()
    cn, kind = LEAVES[role]
    k = key()
    b = (base(name(cn if role != "mosquitto" else "mosquitto"), ca_cert.subject,
              k.public_key(), 365)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if kind == "server"
                                               else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
    if kind == "server":
        hosts = ["gateway"] if role == "gateway" else ["mosquitto", "localhost", "127.0.0.1"] + json.loads((LOCAL/"hosts.json").read_text())
        b = b.add_extension(x509.SubjectAlternativeName([san(h) for h in dict.fromkeys(hosts)]), critical=False)
    c = b.sign(ca_key, hashes.SHA256())
    d = PKI/role
    # Service key is readable by the designated container UID through the dedicated mount.
    # Protect host directory with OS ACLs; on POSIX Docker bind mounts need readable leaf keys.
    write(d/(cn+".key"), pem_key(k), 0o640)
    write(d/(cn+".crt"), pem_cert(c), 0o644)
    write(d/"ca.crt", pem_cert(ca_cert), 0o644)
    return c

def crl():
    k,c = ca()
    revoked = json.loads((LOCAL/"revoked.json").read_text())
    b = x509.CertificateRevocationListBuilder().issuer_name(c.subject).last_update(now()).next_update(now()+dt.timedelta(days=30))
    for serial in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now()).build())
    data = b.sign(k, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    for role in ("mosquitto","gateway"):
        write(PKI/role/"ca.crl",data,0o644)

def env_read():
    return {k:v.strip("'") for line in (ROOT/".env").read_text().splitlines()
            if "=" in line and not line.startswith("#") for k,v in [line.split("=",1)]}

def map_identity():
    c = x509.load_pem_x509_certificate((PKI/"nodered/nodered.crt").read_bytes())
    write(PKI/"gateway/identity.conf",f"{c.serial_number.to_bytes((c.serial_number.bit_length()+7)//8,'big').hex().upper()} {env_read()['PMS_AE_ORIGIN']};\n",0o644)

def init(hosts):
    if (ROOT/".env").exists() or (LOCAL/"ca.key").exists() or (CONF/"conf.json").exists():
        raise SystemExit("Existing or partial deployment: refusing to overwrite. Back up and use a clean checkout if needed.")
    LOCAL.mkdir(parents=True,exist_ok=True)
    if os.name != "nt":
        LOCAL.chmod(0o700)
    k=key()
    subject=name("PMS local CA")
    c=(base(subject,subject,k.public_key(),730)
       .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
       .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                                    data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
                                    encipher_only=False,decipher_only=False),critical=True)
       .sign(k,hashes.SHA256()))
    write(LOCAL/"ca.key",pem_key(k));write(LOCAL/"ca.crt",pem_cert(c),0o644)
    write(LOCAL/"hosts.json",json.dumps(hosts));write(LOCAL/"revoked.json","[]")
    token=lambda: secrets.token_urlsafe(32)
    admin_password=token()
    env={"MYSQL_DATABASE":"mobiusdb","MYSQL_USER":"pms_app","MYSQL_PASSWORD":token(),
         "MYSQL_ROOT_PASSWORD":token(),"INFLUX_PASSWORD":token(),"INFLUX_TOKEN":token(),
         "PMS_INFLUX_WRITE_TOKEN":"NOT_PROVISIONED","GRAFANA_PASSWORD":token(),
         "NODE_RED_ADMIN_USER":"secadmin","NODE_RED_ADMIN_HASH":"'"+bcrypt.hashpw(admin_password.encode(),bcrypt.gensalt()).decode()+"'",
         "NODE_RED_CREDENTIAL_SECRET":token(),"PMS_AE_ORIGIN":"Cpms"+secrets.token_hex(8),
         "PMS_MQTT_BIND":"127.0.0.1","PMS_MQTT_PORT":"18883","PMS_NODE_RED_PORT":"11880",
         "PMS_INFLUX_PORT":"18086","PMS_GRAFANA_PORT":"13001"}
    write(ROOT/".env","\n".join(f"{k}={v}" for k,v in env.items())+"\n")
    write(LOCAL/"node-red-login.txt",f"secadmin\n{admin_password}\n")
    conf={"db":"mysql","dbpass":env["MYSQL_PASSWORD"],"cseBase":"Mobius","cseId":"/Mobius2",
          "spId":"//pms.local","superUser":"Cadmin"+secrets.token_hex(20),"csebaseport":"7579",
          "defaultAccessPolicy":"disable","acpObserveMode":"off","acpiAttachPolicy":"creator",
          "acpDenyLog":"all","dbConnectionLimit":5}
    write(CONF/"conf.json",json.dumps(conf,indent=2),0o640)
    seal_key=secrets.token_bytes(32)
    payload=json.dumps({k:conf[k] for k in ["dbpass","superUser"]},separators=(",",":")).encode()
    write(CONF/"conf.seal.json",json.dumps({"key":seal_key.hex(),"keys":["dbpass","superUser"],
          "seal":hmac.new(seal_key,payload,hashlib.sha256).hexdigest(),"at":now().isoformat()}),0o640)
    for role in LEAVES: issue(role)
    crl();map_identity()
    print("LOCAL_CONFIGURATION_CREATED; no credentials printed. See local/node-red-login.txt.")
    print("POSIX: ensure mounted leaf keys and conf files are readable by their service UIDs, not world-readable.")

def revoke(role):
    cn,_=LEAVES[role]
    c=x509.load_pem_x509_certificate((PKI/role/(cn+".crt")).read_bytes())
    p=LOCAL/"revoked.json"; r=json.loads(p.read_text())
    if c.serial_number not in r:r.append(c.serial_number)
    write(p,json.dumps(r));crl()
    print("CRL_UPDATED; restart affected TLS services and verify an actual reconnect is denied.")

def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("init");s.add_argument("--broker-host",action="append",default=[])
    for cmd in ("revoke","reissue"):
        s=sub.add_parser(cmd);s.add_argument("role",choices=["plant01","nodered","logshipper"])
    sub.add_parser("lock-platform")
    a=p.parse_args()
    if a.cmd=="init":init(a.broker_host)
    elif a.cmd=="revoke":revoke(a.role)
    elif a.cmd=="reissue":
        revoke(a.role);issue(a.role)
        if a.role=="nodered":map_identity()
        print("NEW_LEAF_CREATED; restart affected clients and TLS services")
    else:
        p=CONF/"conf.json";c=json.loads(p.read_text());c["defaultAccessPolicy"]="enable"
        write(p,json.dumps(c,indent=2),0o640)
        print("PLATFORM_LOCKED; restart mobius before application startup")
if __name__=="__main__": main()
