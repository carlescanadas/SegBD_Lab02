"""Metadatos y pruebas del host: diferencia fallo, no ejecutado y éxito observado."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import platform
import re
import secrets
import shutil
import subprocess
import sys
from project_files import ROOT, source_files

def now():
    return datetime.now(timezone.utc).isoformat()

def command(*args):
    r = subprocess.run(args,cwd=ROOT,text=True,capture_output=True)
    return r.stdout.strip() if r.returncode==0 else None

def dump(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n')

def begin(mode,reuse=False):
    out = ROOT/'evidence'/mode
    out.mkdir(parents=True,exist_ok=True)
    meta = out/'metadata.json'
    old = json.loads(meta.read_text()) if meta.exists() else {}
    if reuse and old.get('phase')=='prepared' and not (out/'summary.json').exists():
        print(old['run_id'])
        return
    if any(out.iterdir()):
        identifier = old.get('run_id','legacy_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
        if not re.fullmatch(r'[A-Za-z0-9_-]+',identifier):
            raise ValueError('run_id anterior inválido')
        destination = ROOT/'evidence'/'history'/(identifier+'_'+mode+'_'+secrets.token_hex(2))
        shutil.copytree(out,destination)
        for path in out.iterdir():
            if path.is_file():
                path.unlink()
    run = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'_'+secrets.token_hex(3)
    sources = {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
               for p in source_files()}
    fingerprint = hashlib.sha256(json.dumps(sources,sort_keys=True).encode()).hexdigest()
    values = {'schema_version':2,'run_id':run,'mode':mode,'started_at':now(),
              'phase':'starting','platform':platform.platform(),'architecture':platform.machine(),
              'host_python':platform.python_version(),
              'docker_client_server':command('docker','version','--format','{{.Client.Version}} / {{.Server.Version}}'),
              'compose':command('docker','compose','version','--short'),
              'openssl':command('openssl','version'),
              'git_commit':command('git','rev-parse','HEAD') if (ROOT/'.git').exists() else None,
              'git_dirty':bool(command('git','status','--porcelain')) if (ROOT/'.git').exists() else None,
              'source_fingerprint_sha256':fingerprint,'source_sha256':sources}
    dump(meta,values)
    print(run)

def state(mode,phase,exit_code):
    out = ROOT/'evidence'/mode
    values = json.loads((out/'metadata.json').read_text())
    values.update(phase=phase,updated_at=now(),exit_code=int(exit_code))
    dump(out/'metadata.json',values)
    if int(exit_code):
        dump(out/'failure.json',{'run_id':values['run_id'],'phase':phase,'exit_code':int(exit_code),
              'timestamp':now(),'status':'FAIL','detail':'Consulte el log de la etapa; no se presupone que los casos hayan pasado.'})

def host_checks(mode,inspect_path,network_path):
    out = ROOT/'evidence'/mode
    metadata = json.loads((out/'metadata.json').read_text())
    containers = json.loads(Path(inspect_path).read_text())
    networks = json.loads(Path(network_path).read_text())
    by_service = {x.get('Config',{}).get('Labels',{}).get('com.docker.compose.service'):x for x in containers}
    checks = []
    observed = {}
    for service,port in (('postgres','5432/tcp'),('mysql','3306/tcp')):
        data = by_service.get(service)
        bindings = data.get('NetworkSettings',{}).get('Ports',{}).get(port) if data else None
        all_bindings = [v for vals in data.get('NetworkSettings',{}).get('Ports',{}).values() if vals for v in vals] if data else []
        healthy = bool(data) and data.get('State',{}).get('Running') is True
        network_names = list(data.get('NetworkSettings',{}).get('Networks',{})) if data else []
        net = {n.get('Name'):bool(n.get('Internal')) for n in networks}
        ok = healthy and (not all_bindings and bool(network_names) and all(net.get(n,False) for n in network_names) if mode=='secure'
                         else bool(bindings) and all(b.get('HostIp')=='127.0.0.1' for b in all_bindings))
        observed[service] = {'running':healthy,'image':data.get('Config',{}).get('Image') if data else None,
                             'image_id':data.get('Image') if data else None,'published_ports':all_bindings,
                             'networks':{n:net.get(n) for n in network_names}}
        checks.append({'id':'HOST-'+service.upper()+'-NETWORK','status':'PASS' if ok else 'FAIL',
                       'expected':'sin puertos publicados y red interna' if mode=='secure' else 'puertos limitados a loopback'})
    if mode=='secure':
        marker = 'lab02_'+metadata['run_id']+'_'+mode
        for name in ('postgres.log','mysql-general.log','mysql-slow.log'):
            exists = marker in (out/name).read_text(errors='replace') if (out/name).exists() else False
            checks.append({'id':'HOST-LOG-'+name,'status':'PASS' if exists else 'FAIL','marker':marker})
    report = {'run_id':metadata['run_id'],'timestamp':now(),'mode':mode,'checks':checks,'services':observed,
              'passed':sum(c['status']=='PASS' for c in checks),'failed':sum(c['status']=='FAIL' for c in checks)}
    dump(out/'host_checks.json',report)
    print('Host:',report['passed'],'PASS,',report['failed'],'FAIL')
    return int(report['failed']>0)

def manifest(mode):
    out = ROOT/'evidence'/mode
    lines = [hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name
             for p in sorted(out.iterdir()) if p.is_file() and p.name!='files.sha256']
    (out/'files.sha256').write_text('\n'.join(lines)+'\n')

def main():
    action,mode,*args = sys.argv[1:]
    if mode not in {'vulnerable','secure'}:
        raise ValueError('Escenario inválido')
    if action=='begin': begin(mode,'--reuse' in args)
    elif action=='state': state(mode,*args)
    elif action=='manifest': manifest(mode)
    elif action=='check': return host_checks(mode,*args)
    elif action=='id': print(json.loads((ROOT/'evidence'/mode/'metadata.json').read_text())['run_id'])
    else: raise ValueError('Acción inválida')
    return 0
if __name__=='__main__':
    sys.exit(main())
