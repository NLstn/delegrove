#!/usr/bin/env python3
"""Check the exact disposable publication package and API-only client."""
import os
import pathlib
import subprocess
import tempfile
import yaml

root = pathlib.Path(__file__).resolve().parents[1]
helm = os.environ.get('HELM', 'helm')
chart = root / 'deploy/helm/delegrove-publication'
namespace = 'delegrove-trusted-publication'
values = {
    'confirmDisposable': True, 'image': 'registry.example.test/delegrove@sha256:' + 'a'*64,
    'trustedNodePool': 'fixture', 'apiNamespace': 'preview', 'apiRelease': 'preview',
    'approver': {'serviceIP': '10.96.1.42', 'bundleSecretRef': 'approver-tls', 'databaseSecretRef': 'approver-db'},
    'publisher': {'serviceIP': '10.96.1.43', 'bundleSecretRef': 'publisher-tls', 'databaseSecretRef': 'publisher-db', 'appKeyNames': ['app-123.pem']},
    'databaseEgress': [{'cidr':'192.0.2.10/32','port':5432}],
    'vaultEgress': [{'cidr':'192.0.2.20/32','port':8200}],
    'providerEgress': [{'cidr':'192.0.2.30/32','port':443}],
}
with tempfile.TemporaryDirectory() as tmp:
    path = pathlib.Path(tmp) / 'values.yaml'
    path.write_text(yaml.safe_dump(values))
    def render(*args, success=True):
        p = subprocess.run([helm,'template','publication',str(chart),'-n',namespace,'-f',str(path),*args],capture_output=True,text=True)
        assert (p.returncode == 0) == success, p.stderr or args
        return [d for d in yaml.safe_load_all(p.stdout) if d] if success else []
    subprocess.run([helm,'lint',str(chart),'-n',namespace,'-f',str(path)],check=True)
    docs = render()
    assert len(docs) == 8
    for role, counterpart in [('approver','publisher'),('publisher','approver')]:
        suffix = 'publication-'+role
        select = lambda kind: next(d for d in docs if d['kind']==kind and d['metadata']['name']==suffix)
        assert select('ServiceAccount')['automountServiceAccountToken'] is False
        service = select('Service')['spec']
        assert service['type']=='ClusterIP' and service['clusterIP']==values[role]['serviceIP']
        pod = select('Deployment')['spec']['template']['spec']
        assert pod['automountServiceAccountToken'] is False and pod['enableServiceLinks'] is False
        assert pod['securityContext']['runAsUser']==65532 and pod['securityContext']['seccompProfile']['type']=='RuntimeDefault'
        assert pod['nodeSelector']['delegrove.io/trusted-pool']=='fixture'
        c=pod['containers'][0]
        assert c['env'][1]['valueFrom']['secretKeyRef']['name']==role+'-db'
        assert c['args'][-4:]==['--expected-role',role,'--expected-origin','https://'+values[role]['serviceIP']+':9444']
        for container in pod['containers']+pod['initContainers']:
            assert container['securityContext']=={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
        assert {v['name'] for v in c['volumeMounts']}=={'config','scratch'}
        volume = {v['name']:v for v in pod['volumes']}
        assert volume['input']['secret']['secretName']==role+'-tls'
        names={i['key'] for i in volume['input']['secret']['items']}
        assert ('app-123.pem' in names)==(role=='publisher')
        assert volume['config']['emptyDir']['medium']=='Memory'
        assert 'test -s' in pod['initContainers'][0]['args'][0]
        rule=select('NetworkPolicy')['spec']
        assert rule['policyTypes']==['Ingress','Egress']
        assert rule['ingress']==[{'from':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'preview'}},'podSelector':{'matchLabels':{'app.kubernetes.io/instance':'preview','app.kubernetes.io/component':'api'}}}],'ports':[{'protocol':'TCP','port':9444}]}]
        assert {x['to'][0]['ipBlock']['cidr'] for x in rule['egress']}=={'192.0.2.10/32','192.0.2.20/32','192.0.2.30/32'}
    for override in ('confirmDisposable=false','image=example.test/delegrove:latest','trustedNodePool=','approver.serviceIP=8.8.8.8','publisher.serviceIP=10.96.1.42','publisher.bundleSecretRef=approver-tls','publisher.databaseSecretRef=approver-db','publisher.appKeyNames[0]=../key','providerEgress[0].cidr=0.0.0.0/0','apiNamespace=delegrove-trusted-publication'):
        render('--set',override,success=False)

preview = root/'deploy/helm/delegrove'
flags = ['--set','results.enabled=true,results.keyringSecretRef=test-result','--set','ownerPublication.enabled=true,ownerPublication.binding=sha256:'+'b'*64+',ownerPublication.approverServiceIP=10.96.1.42,ownerPublication.statusServiceIP=10.96.1.43,ownerPublication.clientSecretRef=publication-api,ownerPublication.publicationNamespace='+namespace+',ownerPublication.publicationRelease=publication']
def api_render(*overrides, success=True):
    p=subprocess.run([helm,'template','preview',str(preview),'-n','preview','-f',str(root/'deploy/helm/preview-test-values.yaml'),*flags,*overrides],capture_output=True,text=True)
    assert (p.returncode==0)==success, p.stderr or overrides
    return [d for d in yaml.safe_load_all(p.stdout) if d] if success else []
docs=api_render()
for d in docs:
    if d['kind'] not in ('Deployment','Job','NetworkPolicy'): continue
    if d['kind']=='NetworkPolicy':
        component=d['spec']['podSelector']['matchLabels']['app.kubernetes.io/component']
        rules=[r for r in d['spec']['egress'] if {'protocol':'TCP','port':9444} in r['ports']]
        assert len(rules)==(1 if component=='api' else 0)
        if rules:
            selector=rules[0]['to'][0]
            assert selector['namespaceSelector']['matchLabels']['kubernetes.io/metadata.name']==namespace
            assert selector['podSelector']['matchExpressions'][0]['values']==['approver','publisher']
        continue
    component=d['spec']['template']['metadata']['labels']['app.kubernetes.io/component']
    pod=d['spec']['template']['spec']
    c=pod['containers'][0]
    env={e['name']:e.get('value') for e in c.get('env',[])}
    vol={v['name']:v for v in pod['volumes']}
    if component=='api':
        assert env['OWNER_PUBLICATION_APPROVER_ORIGIN']=='https://10.96.1.42:9444'
        assert env['OWNER_PUBLICATION_STATUS_ORIGIN']=='https://10.96.1.43:9444'
        assert vol['publication-bootstrap']['secret']['secretName']=='publication-api'
        assert len(vol['publication-bootstrap']['secret']['items'])==6
        assert 'publication-bootstrap' not in {m['name'] for m in c['volumeMounts']}
        assert 'publication-runtime' in {m['name'] for m in c['volumeMounts']}
    else:
        assert not any(n.startswith('OWNER_PUBLICATION_') for n in env)
        assert not any(n.startswith('publication-') for n in vol)
for override in ('ownerPublication.clientSecretRef=test-api','ownerPublication.clientSecretRef=test-result','ownerPublication.statusServiceIP=10.96.1.42','ownerPublication.publicationNamespace=default','ownerPublication.enabled=false','apiEgress[0].port=9444','results.enabled=false'):
    api_render('--set',override,success=False)
print('Publication actors and API client package security assertions passed')
