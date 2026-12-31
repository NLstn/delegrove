#!/usr/bin/env python3
"""Render the synthetic-only chart and check its actual security boundaries."""
import os
import pathlib
import subprocess
import yaml

root = pathlib.Path(__file__).resolve().parents[1]
chart = root / 'deploy/helm/delegrove'
values = root / 'deploy/helm/preview-test-values.yaml'
helm = os.environ.get('HELM', 'helm')
subprocess.run([helm, 'lint', str(chart), '-f', str(values)], check=True)


def render(*overrides, success=True):
    p = subprocess.run([helm, 'template', 'preview', str(chart), '-f', str(values), *overrides], text=True, capture_output=True)
    if not success:
        assert p.returncode != 0, f'unsafe config accepted: {overrides}'
        return []
    assert p.returncode == 0, p.stderr
    return [doc for doc in yaml.safe_load_all(p.stdout) if doc]


def template(docs, component):
    return next(d['spec']['template']['spec'] for d in docs
                if d['kind'] in ('Deployment', 'Job') and d['spec']['template']['metadata']['labels']['app.kubernetes.io/component'] == component)


def refs(container):
    return {e['valueFrom']['secretKeyRef']['name'] for e in container.get('env', []) if 'secretKeyRef' in e.get('valueFrom', {})}


docs = render()
assert {d['kind'] for d in docs} == {'ServiceAccount', 'Deployment', 'Job', 'Service', 'Ingress', 'NetworkPolicy'}
assert all(d['automountServiceAccountToken'] is False for d in docs if d['kind'] == 'ServiceAccount')
api, worker, migration = [template(docs, c) for c in ('api', 'worker', 'migration')]
assert len({p['serviceAccountName'] for p in (api, worker, migration)}) == 3
for pod in (api, worker, migration):
    assert pod['automountServiceAccountToken'] is False
    assert pod['securityContext']['runAsUser'] == 65532 and pod['securityContext']['runAsNonRoot'] is True
    assert pod['securityContext']['seccompProfile']['type'] == 'RuntimeDefault'
    assert not any(v.get('hostPath') for v in pod['volumes'])
    for c in pod['containers'] + pod.get('initContainers', []):
        assert '@sha256:' in c['image']
        assert c['securityContext']['allowPrivilegeEscalation'] is False
        assert c['securityContext']['readOnlyRootFilesystem'] is True
        assert c['securityContext']['capabilities']['drop'] == ['ALL']
        assert c['resources']['requests'] and c['resources']['limits']
assert refs(api['containers'][0]) == {'test-api', 'test-oidc'}
assert refs(worker['containers'][0]) == {'test-worker'}
assert refs(migration['containers'][0]) == {'test-migrate'}
assert migration['containers'][0]['args'] == ['migrate']
assert 'vault-bootstrap' not in {v['name'] for v in api['containers'][0]['volumeMounts']}
assert 'vault-runtime' in {v['name'] for v in api['containers'][0]['volumeMounts']}
assert not any('secret' in v for p in [worker, migration] for v in p['volumes'])
assert api['containers'][0]['readinessProbe']['httpGet']['path'] == '/readyz'
assert api['containers'][0]['livenessProbe']['httpGet']['path'] == '/healthz'
assert next(d for d in docs if d['kind'] == 'Service')['spec']['type'] == 'ClusterIP'
assert next(d for d in docs if d['kind'] == 'Ingress')['spec']['tls'][0]['secretName'] == 'test-tls'
for p in (api, worker):
    env = {e['name']: e.get('value') for e in p['containers'][0]['env']}
    assert env['RUNNER_MODE'] == 'demo' and 'OPENAI_API_KEY' not in env
    if p is api:
        assert env['ALLOW_LOCAL_DEV'] == '0' and env['SCHEMA_MANAGED_EXTERNALLY'] == '1'
        assert 'SHARED_EXECUTION_ADAPTER' not in env
    else:
        assert env['WORKER_MANAGED_DEPLOYMENT'] == '1'
for d in docs:
    if d['kind'] != 'NetworkPolicy':
        continue
    spec = d['spec']
    assert set(spec['policyTypes']) == {'Ingress', 'Egress'}
    component = spec['podSelector']['matchLabels']['app.kubernetes.io/component']
    cidrs = {peer['ipBlock']['cidr'] for rule in spec['egress'] for peer in rule['to'] if 'ipBlock' in peer}
    assert cidrs == ({'192.0.2.10/32', '192.0.2.20/32', '192.0.2.30/32'} if component == 'api' else {'192.0.2.10/32'})
    if component != 'api': assert spec['ingress'] == []

# Result decryption is opt-in and its source Secret never reaches the API
# container, migration, demo worker, or vault-token preparation container.
assert 'ARTIFACT_RESULT_KEYRING_FILE' not in {e['name'] for e in api['containers'][0]['env']}
assert not any(v['name'].startswith('result-') for v in api['volumes'])
with_results = render('--set', 'results.enabled=true,results.keyringSecretRef=test-result')
result_api, result_worker, result_migration = [template(with_results,c) for c in ('api','worker','migration')]
env = {e['name']:e.get('value') for e in result_api['containers'][0]['env']}
assert env['ARTIFACT_RESULT_KEYRING_FILE']=='/run/results/keyring.json'
assert env['RUNNER_MODE']=='demo' and 'SHARED_EXECUTION_ADAPTER' not in env
volumes = {v['name']:v for v in result_api['volumes']}
assert volumes['result-bootstrap']['secret']['secretName']=='test-result'
assert volumes['result-bootstrap']['secret']['defaultMode']==0o440
assert volumes['result-bootstrap']['secret']['items']==[{'key':'keyring.json','path':'keyring.json'}]
assert volumes['result-runtime']['emptyDir']=={'medium':'Memory','sizeLimit':'1Mi'}
mounts = {m['name']:m for m in result_api['containers'][0]['volumeMounts']}
assert 'result-bootstrap' not in mounts and mounts['result-runtime']=={'name':'result-runtime','mountPath':'/run/results','readOnly':True}
init = {c['name']:c for c in result_api['initContainers']}
assert {m['name'] for m in init['prepare-result-keyring']['volumeMounts']}=={'result-bootstrap','result-runtime'}
assert 'chmod 600 /runtime/keyring.json' in init['prepare-result-keyring']['args'][0]
assert {m['name'] for m in init['prepare-vault-token']['volumeMounts']}=={'vault-bootstrap','vault-runtime'}
for pod in (result_worker,result_migration):
    assert not any(v['name'].startswith('result-') for v in pod['volumes'])
    assert 'ARTIFACT_RESULT_KEYRING_FILE' not in {e['name'] for e in pod['containers'][0]['env']}

minimal = render('--set', 'broker.enabled=false,broker.reconcileUsage=false,worker.enabled=false,ingress.enabled=false,ingress.controllerNamespace=')
assert not any(d['kind']=='Ingress' for d in minimal)
assert not any(d['kind']=='Deployment' and d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']=='worker' for d in minimal)
minimal_api = template(minimal, 'api')
assert 'initContainers' not in minimal_api
assert not any('secret' in v for v in minimal_api['volumes'])
migration_only = render('--set', 'api.enabled=false,worker.enabled=false,ingress.enabled=false')
assert not any(d['kind'] in ('Deployment', 'Service', 'Ingress') for d in migration_only)
assert len([d for d in migration_only if d['kind']=='Job'])==1
for invalid in (
        'api.enabled=false',
        'mode=production', 'image=example.test/delegrove:latest',
        'database.workerSecretRef=test-api', 'database.migrationSecretRef=test-api',
        'database.egress[0].cidr=0.0.0.0/0', 'ingress.tlsSecretRef=',
        'broker.vaultTokenSecretRef=test-api', 'broker.vaultOrigin=http://vault.example.test',
         'results.enabled=true', 'results.enabled=true,results.keyringSecretRef=test-vault',
        'results.enabled=true,results.keyringSecretRef=test-api',
        'results.enabled=true,results.keyringSecretRef=test-tls',
        'results.enabled=true,results.keyringSecretRef=test-result,broker.enabled=false,broker.reconcileUsage=false',
        'results.enabled=true,results.keyringSecretRef=test-result,api.enabled=false,worker.enabled=false,ingress.enabled=false',
        'worker.replicas=0', 'extraEnv.ALLOW_LOCAL_DEV=1' ):
    render('--set', invalid, success=False)
print('Helm preview admission, secret isolation, restricted pods and exact egress checks passed')

# Owner management is a separate optional API-only client identity. Neither
# raw TLS files nor the control/runtime authorities are shared with workers.
owner = (
    '--set', 'ownerManagement.enabled=true',
    '--set', 'ownerManagement.binding=sha256:' + 'b'*64,
    '--set', 'ownerManagement.serviceIP=10.96.1.41',
    '--set', 'ownerManagement.clientSecretRef=management-client',
    '--set', 'ownerManagement.controlNamespace=delegrove-trusted-fixture',
    '--set', 'ownerManagement.controlRelease=fixture',
)
management = render(*owner)
mapipod, mworker, mmigration = [template(management,c) for c in ('api','worker','migration')]
main = mapipod['containers'][0]
menv = {e['name']:e.get('value') for e in main['env']}
assert menv['OWNER_MANAGEMENT_ORIGIN']=='https://10.96.1.41:9445'
assert menv['OWNER_MANAGEMENT_CONFIRM_DISPOSABLE']=='1' and menv['RUNNER_MODE']=='demo' and 'SHARED_EXECUTION_ADAPTER' not in menv
assert menv['OWNER_MANAGEMENT_CLIENT_KEY_FILE']=='/run/owner-management/client.key'
mv = {v['name']:v for v in mapipod['volumes']}
assert mv['management-bootstrap']['secret']['secretName']=='management-client'
assert mv['management-bootstrap']['secret']['defaultMode']==0o440
assert mv['management-bootstrap']['secret']['items']==[{'key':'client.pem','path':'client.pem'},{'key':'client.key','path':'client.key'},{'key':'server-ca.pem','path':'server-ca.pem'}]
assert mv['management-runtime']['emptyDir']=={'medium':'Memory','sizeLimit':'1Mi'}
assert {'management-runtime'} <= {v['name'] for v in main['volumeMounts']}
assert 'management-bootstrap' not in {v['name'] for v in main['volumeMounts']}
minit={c['name']:c for c in mapipod['initContainers']}
assert {m['name'] for m in minit['prepare-owner-management']['volumeMounts']}=={'management-bootstrap','management-runtime'}
assert 'chmod 600' in minit['prepare-owner-management']['args'][0]
assert {m['name'] for m in minit['prepare-vault-token']['volumeMounts']}=={'vault-bootstrap','vault-runtime'}
for pod in (mworker,mmigration):
    assert not any(v['name'].startswith('management-') for v in pod['volumes'])
    assert not any(e['name'].startswith('OWNER_MANAGEMENT_') for e in pod['containers'][0]['env'])
for d in management:
    if d['kind']!='NetworkPolicy': continue
    component=d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']
    rules=[r for r in d['spec']['egress'] if {'port':9445,'protocol':'TCP'} in r['ports']]
    if component=='api':
        assert rules==[{'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'delegrove-trusted-fixture'}},'podSelector':{'matchLabels':{'app.kubernetes.io/name':'delegrove-private','app.kubernetes.io/instance':'fixture','app.kubernetes.io/component':'control'}}}],'ports':[{'protocol':'TCP','port':9445}]}]
    else: assert not rules
assert not any(v['name'].startswith('management-') for v in api['volumes'])
no_broker=render('--set','broker.enabled=false,broker.reconcileUsage=false',*owner)
assert [c['name'] for c in template(no_broker,'api')['initContainers']]==['prepare-owner-management']
for bad in ('ownerManagement.clientSecretRef=test-api','ownerManagement.clientSecretRef=test-vault','ownerManagement.serviceIP=8.8.8.8','ownerManagement.controlNamespace=default','ownerManagement.controlRelease=','apiEgress[0].port=9445','database.egress[0].port=9445','api.enabled=false,worker.enabled=false,ingress.enabled=false'):
    render(*owner,'--set',bad,success=False)
render('--set','ownerManagement.serviceIP=10.96.1.41',success=False)
print('Private owner management opt-in, exact control egress and client key isolation validated')

render('--set','ownerManagement.restorable=true',success=False)
restore_api=template(render(*owner,'--set','ownerManagement.restorable=true'),'api')
restore_env={e['name']:e.get('value') for e in restore_api['containers'][0]['env']}
assert restore_env['OWNER_MANAGEMENT_RESTORABLE']=='1' and restore_env['RUNNER_MODE']=='demo' and 'SHARED_EXECUTION_ADAPTER' not in restore_env
assert 'OWNER_MANAGEMENT_RESTORABLE' not in menv

# Direct TLS qualification is intentionally a disposable installed API only.
# No generic public ingress: port-forward from a controlled fixture and
# independently prove the real TLS socket with its own server identity.
desktop = owner + (
    '--set', 'worker.enabled=false,ingress.enabled=false,ingress.controllerNamespace=,ingress.className=,ingress.tlsSecretRef=',
    '--set', 'desktopQualification.enabled=true,desktopQualification.tlsSecretRef=desktop-fixture-tls',
)
desktop_ns = ('-n','delegrove-api-installed-fixture')
dt = render(*desktop_ns,*desktop)
assert not any(d['kind']=='Ingress' for d in dt)
assert not any(d['kind']=='Deployment' and d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']=='worker' for d in dt)
dtapi,dtmig=template(dt,'api'),template(dt,'migration')
dmain=dtapi['containers'][0]
denv={e['name']:e.get('value') for e in dmain['env']}
assert denv['DESKTOP_QUALIFICATION_CONFIRM_DISPOSABLE']=='1'
assert denv['DESKTOP_QUALIFICATION_TLS_CERT_FILE']=='/run/desktop-qualification/tls.crt'
assert denv['DESKTOP_QUALIFICATION_TLS_KEY_FILE']=='/run/desktop-qualification/tls.key'
assert denv['RUNNER_MODE']=='demo' and 'SHARED_EXECUTION_ADAPTER' not in denv
assert dmain['ports']==[{'name':'https','containerPort':8080,'protocol':'TCP'}]
for name in ('startupProbe','readinessProbe','livenessProbe'):
    assert dmain[name]['httpGet']['port']=='https' and dmain[name]['httpGet']['scheme']=='HTTPS'
svc=next(d for d in dt if d['kind']=='Service')
assert svc['spec']['type']=='ClusterIP'
assert svc['spec']['ports']==[{'name':'https','port':8080,'targetPort':'https','protocol':'TCP'}]
dvol={v['name']:v for v in dtapi['volumes']}
assert dvol['desktop-bootstrap']['secret']['secretName']=='desktop-fixture-tls'
assert dvol['desktop-bootstrap']['secret']['defaultMode']==0o440
assert dvol['desktop-bootstrap']['secret']['items']==[{'key':'tls.crt','path':'tls.crt'},{'key':'tls.key','path':'tls.key'}]
assert dvol['desktop-runtime']['emptyDir']=={'medium':'Memory','sizeLimit':'1Mi'}
dmount={v['name']:v for v in dmain['volumeMounts']}
assert 'desktop-bootstrap' not in dmount
assert dmount['desktop-runtime']=={'name':'desktop-runtime','mountPath':'/run/desktop-qualification','readOnly':True}
for init in dtapi['initContainers']:
    names={m['name'] for m in init['volumeMounts']}
    if init['name']=='prepare-desktop-qualification':
        assert names=={'desktop-bootstrap','desktop-runtime'} and 'chmod 600' in init['args'][0]
    else:
        assert not any(n.startswith('desktop-') for n in names)
assert not any(v['name'].startswith('desktop-') for v in dtmig['volumes'])
assert not any(e['name'].startswith('DESKTOP_QUALIFICATION') for e in dtmig['containers'][0]['env'])
apipolicy=next(d for d in dt if d['kind']=='NetworkPolicy' and d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']=='api')
assert apipolicy['spec']['ingress']==[]
render(*desktop,success=False)
for bad in ('ownerManagement.enabled=false','worker.enabled=true','ingress.enabled=true',
            'ingress.controllerNamespace=anything','desktopQualification.tlsSecretRef=',
            'desktopQualification.tlsSecretRef=management-client','desktopQualification.tlsSecretRef=test-api',
            'desktopQualification.tlsSecretRef=test-oidc','desktopQualification.enabled=false',
            'publicOrigin=https://example.com','publicOrigin=https://127.0.0.1',
            'publicOrigin=https://a..test','publicOrigin=https://localhost:443','publicOrigin=https://localhost:65536'):
    render(*desktop_ns,*desktop,'--set',bad,success=False)
assert not any(e['name'].startswith('DESKTOP_QUALIFICATION') for e in api['containers'][0]['env'])
assert not any(v['name'].startswith('desktop-') for v in api['volumes'])
print('Desktop qualification exact TLS-only chart, dedicated identity, denied ingress and disabled default passed')
