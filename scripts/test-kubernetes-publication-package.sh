#!/usr/bin/env bash
# Exact chart's actual init and file/mount qualification, not live dispatch.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ $# == 4 ]]
root="$1"; tmp="$2"; cluster="$3"; image="$4"
[[ "$cluster" == "delegrove-preview-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" && "$KUBECONFIG" == "$tmp/kubeconfig" && "$image" == "$cluster-registry:5000/delegrove@sha256:"* ]]
k(){ kubectl --kubeconfig "$KUBECONFIG" --context "kind-$cluster" "$@"; }
ns=delegrove-trusted-publication
k create namespace "$ns"
k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.35
k label node "$cluster-control-plane" delegrove.io/trusted-pool=fixture-trusted --overwrite
mkdir -m 700 "$tmp/publication-bundles"
(cd "$root/backend" && DELEGROVE_PUBLICATION_PACKAGE_FIXTURES_DIR="$tmp/publication-bundles" go test ./cmd/workspace-publication -run '^TestExportPublicationPackageFixtures$' -count=1)
for role in approver publisher; do
  k -n "$ns" create secret generic "$role-bundle" --from-file="$tmp/publication-bundles/$role" >/dev/null
  k -n "$ns" create secret generic "$role-db" --from-literal=database-url='postgres://synthetic:unreachable@127.0.0.1:1/synthetic?sslmode=disable' >/dev/null
done
chart="$root/deploy/helm/delegrove-publication"
helm template publication "$chart" -n "$ns" --set confirmDisposable=true --set-string "image=$image,trustedNodePool=fixture-trusted,apiNamespace=preview,apiRelease=preview,approver.serviceIP=10.96.1.42,approver.bundleSecretRef=approver-bundle,approver.databaseSecretRef=approver-db,publisher.serviceIP=10.96.1.43,publisher.bundleSecretRef=publisher-bundle,publisher.databaseSecretRef=publisher-db,publisher.appKeyNames[0]=app-20.pem,databaseEgress[0].cidr=192.0.2.10/32,vaultEgress[0].cidr=192.0.2.20/32,providerEgress[0].cidr=192.0.2.30/32" --set "databaseEgress[0].port=5432,vaultEgress[0].port=8200,providerEgress[0].port=443" > "$tmp/publication-render.yaml"
k -n "$ns" apply --dry-run=server -f "$tmp/publication-render.yaml" >/dev/null
/usr/bin/python3 - "$tmp/publication-render.yaml" "$tmp/publication-static.yaml" "$tmp/publication-jobs.yaml" <<'PY'
import copy,sys,yaml
render,static,jobs=sys.argv[1:]
docs=[x for x in yaml.safe_load_all(open(render)) if x]
yaml.safe_dump_all([x for x in docs if x['kind'] in ('ServiceAccount','NetworkPolicy','Service')],open(static,'w'))
result=[]
for deployment in [x for x in docs if x['kind']=='Deployment']:
    template=copy.deepcopy(deployment['spec']['template'])
    pod=template['spec'];pod['restartPolicy']='Never'
    role=template['metadata']['labels']['app.kubernetes.io/component']
    c=pod['containers'][0]
    script='''set -eu
       test ! -e /publication-input/config.json
       test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
       for file in /publication-config/*; do test "$(stat -c '%a:%u' "$file")" = 400:65532; done
       if touch /publication-config/write-must-fail 2>/dev/null; then exit 1; fi
       command -v git >/dev/null
    '''
    if role=='approver': script+='test ! -e /publication-config/app-20.pem\n'
    else: script+='test -s /publication-config/app-20.pem\n'
    c['command']=['/bin/sh','-ec']
    c['args']=[script+'echo "Publication package mount checks passed"']
    for key in ('ports','startupProbe','readinessProbe'): c.pop(key,None)
    job={'apiVersion':'batch/v1','kind':'Job','metadata':{'name':role+'-package-smoke'},'spec':{'backoffLimit':0,'activeDeadlineSeconds':150,'template':template}}
    result.append(job)
    if role=='approver':
        bad=copy.deepcopy(job);bad['metadata']['name']='wrong-role-package-smoke'
        args=bad['spec']['template']['spec']['initContainers'][1]['args']
        args[args.index('--expected-role')+1]='publisher'
        result.append(bad)
yaml.safe_dump_all(result,open(jobs,'w'))
PY
k -n "$ns" apply -f "$tmp/publication-static.yaml" >/dev/null
k -n "$ns" apply -f "$tmp/publication-jobs.yaml" >/dev/null
for role in approver publisher; do
  k -n "$ns" wait --for=condition=Complete "job/$role-package-smoke" --timeout=150s
  k -n "$ns" logs "job/$role-package-smoke" | grep -F 'Publication package mount checks passed'
  k -n "$ns" logs "job/$role-package-smoke" -c check-config | grep -F 'no listener or provider started'
done
k -n "$ns" wait --for=condition=Failed job/wrong-role-package-smoke --timeout=150s
k -n "$ns" logs job/wrong-role-package-smoke -c check-config | grep -F 'invalid dedicated publication configuration'
echo 'Actual disposable publication package: normal binary check, role isolation and protected mounts passed'
