#!/usr/bin/env bash
# Called only from the isolated clean-preview CI. Exercise the exact chart's
# nonroot init/package/check containers on real Kubernetes; not a live runner
# installation or a substitute for the gVisor/CSI worker qualification.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ $# == 4 ]]
root="$1"; tmp="$2"; cluster="$3"; image="$4"
[[ "$cluster" == "delegrove-preview-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" && "$KUBECONFIG" == "$tmp/kubeconfig" && "$image" == "$cluster-registry:5000/delegrove@sha256:"* ]]
k(){ kubectl --kubeconfig "$KUBECONFIG" --context "kind-$cluster" "$@"; }
ns=delegrove-trusted-fixture
k create namespace "$ns"
k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.35
k label node "$cluster-control-plane" delegrove.io/trusted-pool=fixture-trusted
chart="$root/deploy/helm/delegrove-private"
values="$root/deploy/helm/private-test-values.yaml"
helm template fixture "$chart" -n "$ns" -f "$values" --set-string "image=$image" > "$tmp/private-render.yaml"
k -n "$ns" apply --dry-run=server -f "$tmp/private-render.yaml" >/dev/null
# Both raw bundles are minted from local test fixture constructors, never
# from external provider accounts or an existing installation. Their trust
# fixtures deliberately do not share working live DB/runner identities.
mkdir -m 700 "$tmp/private-bundles"
(cd "$root/backend" && DELEGROVE_PRIVATE_PACKAGE_FIXTURES_DIR="$tmp/private-bundles" go test ./cmd/workspace-control ./cmd/workspace-worker -run '^TestExportPrivatePackageFixture$' -count=1)
for role in control worker; do
  k -n "$ns" create secret generic "$role-config" --from-file="$tmp/private-bundles/$role" >/dev/null
  k -n "$ns" create secret generic "$role-database" --from-literal=database-url='postgres://synthetic:unreachable@127.0.0.1:1/synthetic?sslmode=disable' >/dev/null
done
mkdir -m 700 "$tmp/private-catalog"
printf '%s' 'approved synthetic instruction' > "$tmp/catalog.txt"
asset="instruction-$(sha256sum "$tmp/catalog.txt" | cut -d' ' -f1).md"
mv "$tmp/catalog.txt" "$tmp/private-catalog/$asset"
k -n "$ns" create secret generic control-catalog --from-file="$tmp/private-catalog" >/dev/null
# Actual existing trusted claim; no host observer is fabricated and no live
# preflight is claimed. This is only the file/mount qualification.
k -n "$ns" apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: fixture-observations
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: standard
  resources:
    requests: {storage: 1Mi}
YAML
# Install only the chart's service identities and policies. Derive exact Pod
# specs from the two rendered Deployments, replacing the main command with
# a fixed synthetic assertion. All init commands, mounts and security
# contexts remain untouched. No controller/worker dispatch is attempted.
/usr/bin/python3 - "$tmp/private-render.yaml" "$tmp/private-static.yaml" "$tmp/private-jobs.yaml" "$asset" <<'PY'
import copy,sys,yaml
render,static,jobs,asset=sys.argv[1:]
docs=[x for x in yaml.safe_load_all(open(render)) if x]
yaml.safe_dump_all([x for x in docs if x['kind'] in ('ServiceAccount','NetworkPolicy','Service')],open(static,'w'))
result=[]
for dep in [x for x in docs if x['kind']=='Deployment']:
    template=copy.deepcopy(dep['spec']['template']);pod=template['spec'];pod['restartPolicy']='Never'
    role=template['metadata']['labels']['app.kubernetes.io/component'];c=pod['containers'][0]
    script='''set -eu
       test ! -e /package-input/config.json
       test ! -e /package-catalog
       test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
       test "$(stat -c '%a:%u' /package-runtime/files)" = 700:65532
       test "$(stat -c '%a:%u' /package-runtime/files/config.json)" = 400:65532
       for file in /package-runtime/files/*; do if test -f "$file"; then test "$(stat -c '%a:%u' "$file")" = 400:65532; fi; done
       if touch /package-runtime/files/write-must-fail 2>/dev/null; then exit 1; fi
       if touch /package-observations/write-must-fail 2>/dev/null; then exit 1; fi
    '''
    if role=='control': script+=f'''test "$(stat -c '%a:%u' /package-transfer/private)" = 700:65532
       test "$(stat -c '%a:%u' /package-runtime/files/catalog/{asset})" = 400:65532
       test "$TMPDIR" = /package-transfer/private
       command -v git >/dev/null
       test -z "$(ls -A "$TMPDIR")"
    '''
    else: script+='''test ! -e /package-runtime/files/catalog
       test ! -e /package-transfer
       if /usr/local/bin/delegrove-workspace-worker --confirm-disposable --check-package-ready; then exit 1; fi
    '''
    c['command']=['/bin/sh','-ec'];c['args']=[script+'\necho "Private package mount checks passed"']
    for key in ('ports','startupProbe','readinessProbe'): c.pop(key,None)
    job={'apiVersion':'batch/v1','kind':'Job','metadata':{'name':role+'-package-smoke'},'spec':{'backoffLimit':0,'activeDeadlineSeconds':150,'template':template}}
    result.append(job)
    if role=='control':
        bad=copy.deepcopy(job);bad['metadata']['name']='invalid-package-smoke'
        for v in bad['spec']['template']['spec']['volumes']:
            if v['name']=='input':v['secret']['secretName']='invalid-control-config'
        result.append(bad)
yaml.safe_dump_all(result,open(jobs,'w'))
PY
k -n "$ns" create secret generic invalid-control-config --from-literal=config.json='{"Unknown":true}' >/dev/null
k -n "$ns" apply -f "$tmp/private-static.yaml" >/dev/null
k -n "$ns" apply -f "$tmp/private-jobs.yaml" >/dev/null
for role in control worker; do
  k -n "$ns" wait --for=condition=Complete "job/$role-package-smoke" --timeout=150s
  k -n "$ns" logs "job/$role-package-smoke" | grep -F 'Private package mount checks passed'
  k -n "$ns" logs "job/$role-package-smoke" -c prepare-package | grep -F 'Private disposable package files staged'
  if [[ "$role" == control ]]; then
    k -n "$ns" logs "job/$role-package-smoke" -c check-package | grep -F 'configuration files and patch runtime validated'
  else
    k -n "$ns" logs "job/$role-package-smoke" -c check-package | grep -F 'files and controller identity validated'
  fi
done
k -n "$ns" wait --for=condition=Failed job/invalid-package-smoke --timeout=150s
k -n "$ns" logs job/invalid-package-smoke -c prepare-package | grep -F 'invalid'
# No main container may run after the malformed init. Neither a network
# listener nor an execution claim is asserted by this test.
k -n "$ns" get pods -l job-name=invalid-package-smoke -o json | /usr/bin/python3 -c 'import json,sys; p=json.load(sys.stdin)["items"]; assert len(p)==1; s=p[0]["status"]; assert s["initContainerStatuses"][0]["state"]["terminated"]["exitCode"]!=0; assert not any("running" in c.get("state",{}) or "terminated" in c.get("state",{}) for c in s.get("containerStatuses",[]))'
echo 'Actual private chart init staging, owner-only read-only files, separate roles and invalid package fail-closed verified (no live dispatch)'
