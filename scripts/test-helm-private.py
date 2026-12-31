#!/usr/bin/env python3
"""Pin the disposable private chart's actual rendered security boundaries."""
import os
import pathlib
import subprocess
import yaml

root = pathlib.Path(__file__).resolve().parents[1]
chart = root / 'deploy/helm/delegrove-private'
values = root / 'deploy/helm/private-test-values.yaml'
helm = os.environ.get('HELM', 'helm')
ns = 'delegrove-trusted-fixture'
subprocess.run([helm, 'lint', str(chart), '-f', str(values), '-n', ns], check=True)


def render(*overrides, success=True, namespace=ns):
    p = subprocess.run([helm, 'template', 'fixture', str(chart), '-n', namespace, '-f', str(values), *overrides], text=True, capture_output=True)
    if not success:
        assert p.returncode != 0, f'unsafe config accepted: {overrides}'
        return []
    assert p.returncode == 0, p.stderr
    return [doc for doc in yaml.safe_load_all(p.stdout) if doc]


docs = render()
assert {d['kind'] for d in docs} == {'ServiceAccount', 'Deployment', 'Service', 'NetworkPolicy'}
assert all(d['automountServiceAccountToken'] is False for d in docs if d['kind'] == 'ServiceAccount')
pods = {d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']: d['spec']['template']['spec'] for d in docs if d['kind'] == 'Deployment'}
assert set(pods) == {'control', 'worker'}
assert len({p['serviceAccountName'] for p in pods.values()}) == 2
for role, pod in pods.items():
    assert pod['automountServiceAccountToken'] is False
    assert pod['securityContext'] == {'runAsNonRoot': True, 'runAsUser': 65532, 'runAsGroup': 65532, 'seccompProfile': {'type': 'RuntimeDefault'}}
    assert not any(pod.get(k) for k in ('hostNetwork', 'hostPID', 'hostIPC', 'shareProcessNamespace'))
    assert pod['nodeSelector']['delegrove.io/trusted-pool'] == 'fixture-trusted'
    vols = {v['name']: v for v in pod['volumes']}
    assert not any(v.get('hostPath') for v in vols.values())
    assert vols['input']['secret'] == {'secretName': role+'-config', 'defaultMode': 0o444}
    assert vols['runtime']['emptyDir'] == {'medium': 'Memory', 'sizeLimit': '4Mi'}
    assert vols['observations']['persistentVolumeClaim'] == {'claimName': 'fixture-observations', 'readOnly': True}
    prepare, check = pod['initContainers']
    runtime = pod['containers'][0]
    for c in (prepare, check, runtime):
        assert '@sha256:' in c['image']
        assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}}
        assert c['resources']['requests'] and c['resources']['limits']
    assert prepare['args'] == ['--confirm-disposable', '--prepare-package']
    assert check['args'] == ['--confirm-disposable', '--config', '/package-runtime/files/config.json', '--check-config']
    assert {m['name'] for m in prepare['volumeMounts']} == ({'input','runtime','transfer','catalog'} if role=='control' else {'input','runtime'})
    assert {m['name'] for m in check['volumeMounts']} == ({'runtime','observations','transfer'} if role=='control' else {'runtime','observations'})
    assert {m['name'] for m in runtime['volumeMounts']} == ({'runtime','observations','transfer'} if role=='control' else {'runtime','observations','ready'})
    assert all(m['readOnly'] is True for c in (check,runtime) for m in c['volumeMounts'] if m['name'] in ('runtime','observations'))
    expected_env = [{'name':'WORKSPACE_'+role.upper()+'_DATABASE_URL', 'valueFrom':{'secretKeyRef':{'name': role+'-database','key':'database-url'}}}]
    if role == 'control':
        scratch = {'name':'TMPDIR','value':'/package-transfer/private'}
        expected_env.append(scratch)
        assert check['env'] == [scratch]
        assert vols['transfer']['emptyDir'] == {'sizeLimit':'1Gi'}
    else:
        assert 'env' not in check
    assert runtime['env'] == expected_env
    assert not any('secretKeyRef' in str(c.get('env')) for c in (prepare,check))
    assert next(e['value'] for e in prepare['env'] if e['name']=='DELEGROVE_VERIFICATION_ENDPOINTS')=='10.0.0.2:9443,10.0.0.3:8443,10.0.0.4:8443'
    assert runtime['startupProbe'] and runtime['readinessProbe']
    assert runtime['args'][:3] == ['--confirm-disposable','--config','/package-runtime/files/config.json']
    assert ('--package-ready' in runtime['args']) == (role=='worker')
    if role=='worker':
        assert runtime['readinessProbe']['exec']['command'][-1]=='--check-package-ready'
        assert not any(v['name'] in ('catalog','transfer') for v in pod['volumes'])
services = [d for d in docs if d['kind']=='Service']
assert len(services)==1 and services[0]['spec']['type']=='ClusterIP' and services[0]['spec']['clusterIP']=='10.96.1.40'
assert {p['port'] for p in services[0]['spec']['ports']}=={9444,9443,8443}
policies = {d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']: d['spec'] for d in docs if d['kind']=='NetworkPolicy'}
assert all(set(p['policyTypes'])=={'Ingress','Egress'} for p in policies.values())
assert policies['worker']['ingress']==[]
assert policies['control']['ingress'][0]['from'][0]['podSelector']['matchLabels']['app.kubernetes.io/component']=='worker'
for route, port in zip(('artifact','broker'),(9443,8443)):
    rule=next(r for r in policies['control']['ingress'] if r['ports'][0]['port']==port)
    assert rule['from']==[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'delegrove-gateways-fixture'}},'podSelector':{'matchLabels':{'delegrove.io/sandbox-route':route}}}]
assert policies['worker']['egress'][0]['ports']==[{'port':9444,'protocol':'TCP'}]
assert policies['worker']['egress'][1:]==policies['control']['egress'][:5]
assert {'cidr':'10.0.0.4/32'}==policies['worker']['egress'][5]['to'][0]['ipBlock']
assert {'cidr':'10.10.1.3/32'}==policies['control']['egress'][5]['to'][0]['ipBlock']
assert '10.10.1.3/32' not in str(policies['worker'])
assert all('to' in r and r['to'] for p in policies.values() for r in p['egress'])
assert not any(d['kind']=='Deployment' and d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']=='worker' for d in render('--set','worker.enabled=false'))
for setting in (
 'confirmDisposable=false', 'mode=production', 'image=mutable:latest', 'trustedNodePool=',
 'gatewayNamespace=delegrove-trusted-fixture','gatewayNamespace=delegrove-sandbox-fixture',
 'control.serviceIP=8.8.8.8', 'control.databaseSecretRef=control-config',
 'worker.bundleSecretRef=control-config','control.textCatalogSecretRef=worker-database',
 'control.upstreamEgress[0].cidr=0.0.0.0/0','runnerAPIEgress[0].protocol=UDP',
 'worker.egress[0].cidr=10.10.1.3/32','databaseEgress[0].cidr=10.10.0.0/16','verificationEgress[0].cidr=10.0.0.0/16','verificationEgress[0].cidr=8.8.8.8/32',
 'extraField=unexpected',
): render('--set',setting,success=False)
render(namespace='delegrove-sandbox-fixture',success=False)
print('Private chart: strict disposable scope, separated init/runtime secrets, identities, bound private endpoints and network policy validated')

# System trust is an explicit complete operator CA bundle, distinct from
# provider-scoped roots, and is never exposed to the workspace worker.
with_trust=render('--set','control.systemTrustBundleConfigMap=reviewed-system-trust')
trusted_pods={d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']:d['spec']['template']['spec'] for d in with_trust if d['kind']=='Deployment'}
control,worker=trusted_pods['control'],trusted_pods['worker']
assert next(v['configMap'] for v in control['volumes'] if v['name']=='system-trust')=={'name':'reviewed-system-trust','items':[{'key':'ca-bundle.pem','path':'ca-bundle.pem'}]}
for container in (control['initContainers'][1],control['containers'][0]):
    assert {'name':'SSL_CERT_FILE','value':'/package-system-trust/ca-bundle.pem'} in container['env']
    assert {'name':'system-trust','mountPath':'/package-system-trust','readOnly':True} in container['volumeMounts']
assert 'system-trust' not in str(control['initContainers'][0]) and 'system-trust' not in str(worker)
print('Explicit control-only system trust bundle validated')

# Reserved mode is an explicit chart + typed bundle agreement. Only the
# init container receives the nonsecret expected mode; the signed image,
# private endpoints, DB boundaries and runtime mounts remain unchanged.
assert all(next(e['value'] for e in p['initContainers'][0]['env'] if e['name']=='DELEGROVE_WORKSPACE_RUN_MODE')=='' for p in pods.values())
render('--set','agentRunMode=interactive-v1',success=False) # catalog configured in fixture
interactive=render('--set','agentRunMode=interactive-v1','--set','control.textCatalogSecretRef=')
interactive_pods={d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']:d['spec']['template']['spec'] for d in interactive if d['kind']=='Deployment'}
assert set(interactive_pods)=={'control','worker'}
for role,pod in interactive_pods.items():
    prepare=pod['initContainers'][0]
    assert {'name':'DELEGROVE_WORKSPACE_RUN_MODE','value':'interactive-v1'} in prepare['env']
    assert all(v['name']!='catalog' for v in pod['volumes'])
    assert pod['containers'][0]['env']==pods[role]['containers'][0]['env']
    assert not any('runtime-root' in str(v) or 'interactive-key' in str(v) for v in pod['volumes'])
assert {d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']:d['spec'] for d in interactive if d['kind']=='NetworkPolicy'}==policies
render('--set','agentRunMode=unsupported',success=False)
print('Reserved interactive chart mode is explicit; network and credential boundaries unchanged')

# Owner management is a fourth isolated TCP service; neither the ordinary
# runner paths nor the worker receive the management route or credentials.
management = (
    '--set', 'ownerManagement.enabled=true',
    '--set', 'ownerManagement.serviceIP=10.96.1.41',
    '--set', 'ownerManagement.apiNamespace=delegrove-preview-fixture',
    '--set', 'ownerManagement.apiRelease=preview',
)
render(*management, success=False)
with_management = render('--set', 'agentRunMode=interactive-v1', '--set', 'control.textCatalogSecretRef=', *management)
management_service = next(d for d in with_management if d['kind']=='Service' and d['metadata']['name'].endswith('-owner-management'))
assert management_service['spec']['clusterIP']=='10.96.1.41'
assert management_service['spec']['ports']==[{'name':'owner-mgmt','port':9445,'targetPort':'owner-mgmt'}]
mpods={d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']:d['spec']['template']['spec'] for d in with_management if d['kind']=='Deployment'}
assert {'name':'owner-mgmt','containerPort':9445} in mpods['control']['containers'][0]['ports']
# Kubernetes validates IANA service port names (maximum 15 characters),
# including named targetPort and matching container ports. Helm template
# alone does not run that API validation.
for doc in with_management:
    if doc['kind'] == 'Service':
        for port in doc['spec']['ports']:
            assert len(port['name']) <= 15
            if isinstance(port['targetPort'], str):
                assert len(port['targetPort']) <= 15
    if doc['kind'] == 'Deployment':
        for container in doc['spec']['template']['spec']['containers']:
            for port in container.get('ports', []):
                if 'name' in port:
                    assert len(port['name']) <= 15
assert any(x['name']=='DELEGROVE_OWNER_MANAGEMENT_ORIGIN' and x['value']=='https://10.96.1.41:9445' for x in mpods['control']['initContainers'][0]['env'])
assert not any(x['name']=='DELEGROVE_OWNER_MANAGEMENT_ORIGIN' for x in mpods['worker']['initContainers'][0]['env'])
policies={d['metadata']['name']:d['spec'] for d in with_management if d['kind']=='NetworkPolicy'}
control_policy=policies['fixture-private-control']
ingress=[r for r in control_policy['ingress'] if {'port':9445,'protocol':'TCP'} in r['ports']]
assert len(ingress)==1 and ingress[0]['from']==[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'delegrove-preview-fixture'}},'podSelector':{'matchLabels':{'app.kubernetes.io/name':'delegrove','app.kubernetes.io/instance':'preview','app.kubernetes.io/component':'api'}}}]
assert '9445' not in str(policies['fixture-private-worker'])
render('--set', 'agentRunMode=interactive-v1', '--set', 'control.textCatalogSecretRef=', *management, '--set', 'ownerManagement.apiNamespace=delegrove-gateways-fixture', success=False)
render('--set', 'agentRunMode=interactive-v1', '--set', 'control.textCatalogSecretRef=', *management, '--set', 'ownerManagement.serviceIP=10.96.1.40', success=False)

# Restore capability must be explicit, consistent across the two private
# package preparations, and cannot be selected without owner management.
render('--set','restorableInteractive=true',success=False)
render('--set','agentRunMode=interactive-v1','--set','control.textCatalogSecretRef=','--set','restorableInteractive=true',success=False)
restored=render('--set','agentRunMode=interactive-v1','--set','control.textCatalogSecretRef=',*management,'--set','restorableInteractive=true')
for d in restored:
    if d['kind']=='Deployment':
        assert {'name':'DELEGROVE_WORKSPACE_RESTORABLE','value':'1'} in d['spec']['template']['spec']['initContainers'][0]['env']
for d in with_management:
    if d['kind']=='Deployment':
        assert not any(e['name']=='DELEGROVE_WORKSPACE_RESTORABLE' for e in d['spec']['template']['spec']['initContainers'][0]['env'])
assert [d for d in restored if d['kind']=='NetworkPolicy']==[d for d in with_management if d['kind']=='NetworkPolicy']
control_only=render('--set','agentRunMode=interactive-v1','--set','control.textCatalogSecretRef=',*management,'--set','restorableInteractive=true','--set','worker.enabled=false')
assert {d['spec']['template']['metadata']['labels']['app.kubernetes.io/component'] for d in control_only if d['kind']=='Deployment'}=={'control'}

# Distinct worker components preserve the primary's immutable selector, and
# each independently issued certificate/DB bundle gets its own Pod identity.
primary_id='7f0ee6a1-f23a-423b-9a03-000000000001'
secondary_id='7f0ee6a1-f23a-423b-9a03-000000000002'
secondary=(
    '--set','worker.holderID='+primary_id,
    '--set','worker.additional[0].name=second',
    '--set','worker.additional[0].holderID='+secondary_id,
    '--set','worker.additional[0].bundleSecretRef=second-config',
    '--set','worker.additional[0].databaseSecretRef=second-database',
)
multiple=render(*secondary)
deployments={d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']:d for d in multiple if d['kind']=='Deployment'}
assert set(deployments)=={'control','worker','worker-second'}
for component, holder, bundle, db in [('worker',primary_id,'worker-config','worker-database'),('worker-second',secondary_id,'second-config','second-database')]:
    dep=deployments[component]
    assert dep['spec']['replicas']==1 and dep['spec']['strategy']=={'type':'Recreate'}
    pod=dep['spec']['template']['spec']
    assert dep['spec']['selector']['matchLabels']['app.kubernetes.io/component']==component
    assert pod['automountServiceAccountToken'] is False
    assert {'name':'DELEGROVE_WORKER_HOLDER_ID','value':holder} in pod['initContainers'][0]['env']
    assert next(v['secret']['secretName'] for v in pod['volumes'] if v['name']=='input')==bundle
    assert pod['containers'][0]['env']==[{'name':'WORKSPACE_WORKER_DATABASE_URL','valueFrom':{'secretKeyRef':{'name':db,'key':'database-url'}}}]
    assert not any(v['name'] in ('catalog','transfer','system-trust') for v in pod['volumes'])
assert len({d['spec']['template']['spec']['serviceAccountName'] for d in deployments.values()})==3
assert 'DELEGROVE_WORKER_HOLDER_ID' not in str(deployments['control'])
multi_pol={d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']:d['spec'] for d in multiple if d['kind']=='NetworkPolicy'}
assert set(multi_pol)==set(deployments)
assert multi_pol['worker']['egress']==multi_pol['worker-second']['egress']
assert multi_pol['worker-second']['ingress']==[]
assert multi_pol['control']['ingress'][0]['ports']==[{'port':9444,'protocol':'TCP'}]
assert {p['podSelector']['matchLabels']['app.kubernetes.io/component'] for p in multi_pol['control']['ingress'][0]['from']}=={'worker','worker-second'}
assert {d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']:d['spec']['selector'] for d in render() if d['kind']=='Deployment'}=={k:deployments[k]['spec']['selector'] for k in ('control','worker')}
for bad in ('worker.holderID=', 'worker.enabled=false', 'worker.additional[0].holderID='+primary_id, 'worker.additional[0].holderID=00000000-0000-0000-0000-000000000000', 'worker.additional[0].bundleSecretRef=worker-config','worker.additional[0].databaseSecretRef=control-database','worker.additional[0].name=Invalid'):
    render(*secondary,'--set',bad,success=False)
render(*secondary,'--set','worker.additional[1].name=second','--set','worker.additional[1].holderID=7f0ee6a1-f23a-423b-9a03-000000000003','--set','worker.additional[1].bundleSecretRef=third-config','--set','worker.additional[1].databaseSecretRef=third-database',success=False)
print('Multiple workers require distinct pinned holders, non-overlapping selectors and separate reviewed Secret references')
