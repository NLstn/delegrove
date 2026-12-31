{{- define "delegrove.name" -}}
{{- printf "%s-delegrove" .Release.Name | trunc 48 | trimSuffix "-" -}}
{{- end -}}
{{- define "delegrove.labels" -}}
app.kubernetes.io/name: delegrove
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{- define "delegrove.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "delegrove.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}
{{- define "delegrove.validate" -}}
{{- if gt (len .Release.Name) 37 }}{{ fail "release name must be at most 37 characters" }}{{ end -}}
{{- if ne .Values.mode "synthetic-preview" }}{{ fail "only synthetic-preview is supported; there is no production shared-workspace deployment" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9.:/_-]*@sha256:[a-f0-9]{64}$" .Values.image) }}{{ fail "image must be an immutable repository@sha256 digest" }}{{ end -}}
{{- if not (regexMatch "^https://[a-zA-Z0-9.-]+(:[0-9]+)?$" .Values.publicOrigin) }}{{ fail "publicOrigin must be an HTTPS origin without path" }}{{ end -}}
{{- if not (hasPrefix "https://" .Values.oidc.issuer) }}{{ fail "OIDC HTTPS issuer required" }}{{ end -}}
{{- $migration := required "migration database Secret required" .Values.database.migrationSecretRef -}}
{{- $api := required "API database Secret required" .Values.database.apiSecretRef -}}
{{- $oidc := required "OIDC client Secret required" .Values.oidc.clientSecretRef -}}
{{- if or (eq $migration $api) (eq $api $oidc) (eq $migration $oidc) }}{{ fail "migration, API and OIDC Secrets must be distinct" }}{{ end -}}
{{- if and (not .Values.api.enabled) (or .Values.worker.enabled .Values.ingress.enabled) }}{{ fail "migration-only mode cannot enable worker or ingress" }}{{ end -}}
{{- if .Values.worker.enabled -}}
{{- $worker := required "dedicated worker database Secret required" .Values.database.workerSecretRef -}}
{{- if or (eq $worker $migration) (eq $worker $api) (eq $worker $oidc) }}{{ fail "worker must use a distinct DB Secret" }}{{ end -}}
{{- end -}}
{{- if not .Values.oidc.clientID }}{{ fail "OIDC clientID required" }}{{ end -}}
{{- if not .Values.oidc.allowedEmails }}{{ fail "explicit allowed email list required" }}{{ end -}}
{{- if not .Values.database.egress }}{{ fail "explicit PostgreSQL egress CIDR and port required" }}{{ end -}}
{{- if not .Values.apiEgress }}{{ fail "explicit OIDC egress CIDR and port required" }}{{ end -}}
{{- range concat .Values.database.egress .Values.apiEgress -}}
{{- if or (hasSuffix "/0" .cidr) (not .cidr) (not .port) }}{{ fail "network egress must have a specific CIDR (no catch-all) and port" }}{{ end -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- if or (not .Values.ingress.controllerNamespace) (not .Values.ingress.className) (not .Values.ingress.tlsSecretRef) (contains ":" (trimPrefix "https://" .Values.publicOrigin)) }}{{ fail "ingress requires controller namespace, class, TLS Secret and public HTTPS hostname without port" }}{{ end -}}
{{- end -}}
{{- if .Values.broker.enabled -}}
{{- if or (not .Values.broker.policyConfigMap) (not .Values.broker.vaultTokenSecretRef) (not (hasPrefix "https://" .Values.broker.vaultOrigin)) (not .Values.broker.vaultMount) }}{{ fail "broker requires approved policy ConfigMap, token Secret and HTTPS KV-v2 origin" }}{{ end -}}
{{- $token := .Values.broker.vaultTokenSecretRef -}}
{{- if or (eq $token $migration) (eq $token $api) (eq $token $oidc) (eq $token .Values.database.workerSecretRef) }}{{ fail "vault token must use a separate Secret" }}{{ end -}}
{{- else if .Values.broker.reconcileUsage }}{{ fail "usage reconciliation requires the broker" }}{{ end -}}
{{- if .Values.results.enabled -}}
{{- if or (not .Values.api.enabled) (not .Values.broker.enabled) }}{{ fail "retained result access requires the API and credential broker" }}{{ end -}}
{{- $keyring := required "protected result keyring Secret required" .Values.results.keyringSecretRef -}}
{{- if or (eq $keyring $migration) (eq $keyring $api) (eq $keyring $oidc) (eq $keyring .Values.database.workerSecretRef) (eq $keyring .Values.broker.vaultTokenSecretRef) (eq $keyring .Values.ingress.tlsSecretRef) }}{{ fail "result keyring must use a separate Secret" }}{{ end -}}
{{- end -}}
{{- $management := .Values.ownerManagement -}}
{{- if $management.enabled -}}
{{- if or (not .Values.api.enabled) (not $management.binding) (not $management.serviceIP) (not $management.clientSecretRef) (not $management.controlNamespace) (not $management.controlRelease) (not (hasPrefix "delegrove-trusted-" $management.controlNamespace)) (eq $management.controlNamespace .Release.Namespace) (hasPrefix "kube-" .Release.Namespace) (hasPrefix "delegrove-sandbox-" .Release.Namespace) (hasPrefix "delegrove-workspace-control-" .Release.Namespace) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" $management.serviceIP)) }}{{ fail "explicit private owner management Service, installation binding, API and distinct trusted control identity required" }}{{ end -}}
{{- $client := $management.clientSecretRef -}}
{{- if or (eq $client $migration) (eq $client $api) (eq $client $oidc) (eq $client .Values.database.workerSecretRef) (eq $client .Values.broker.vaultTokenSecretRef) (eq $client .Values.results.keyringSecretRef) (eq $client .Values.ingress.tlsSecretRef) }}{{ fail "owner management must use a separate API-only client TLS Secret" }}{{ end -}}
{{- range concat .Values.database.egress .Values.apiEgress -}}
{{- if eq (int .port) 9445 }}{{ fail "owner management egress must use only the exact private control pod selector" }}{{ end -}}
{{- end -}}
{{- else if or $management.restorable $management.binding $management.serviceIP $management.clientSecretRef $management.controlNamespace $management.controlRelease }}{{ fail "disabled owner management must not name an installation, Secret or control identity" }}
{{- end -}}
{{- $desktop := .Values.desktopQualification -}}
{{- if $desktop.enabled -}}
{{- if or (not .Values.api.enabled) (not $management.enabled) .Values.worker.enabled .Values.ingress.enabled .Values.ingress.controllerNamespace .Values.ingress.className .Values.ingress.tlsSecretRef (not (hasPrefix "delegrove-api-installed-" .Release.Namespace)) (not (regexMatch "^https://(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+test)(:[1-9][0-9]{0,4})?$" .Values.publicOrigin)) }}{{ fail "Desktop direct TLS requires an installed synthetic API namespace, reserved fixture origin, owner management and no worker or ingress" }}{{ end -}}
{{- $port := regexFind ":[0-9]+$" .Values.publicOrigin -}}
{{- if and $port (or (eq $port ":443") (gt (int (trimPrefix ":" $port)) 65535)) }}{{ fail "Desktop direct TLS requires a canonical fixture origin port" }}{{ end -}}
{{- $tls := required "separate disposable Desktop TLS Secret required" $desktop.tlsSecretRef -}}
{{- if or (eq $tls $migration) (eq $tls $api) (eq $tls $oidc) (eq $tls .Values.database.workerSecretRef) (eq $tls .Values.broker.vaultTokenSecretRef) (eq $tls .Values.results.keyringSecretRef) (eq $tls $management.clientSecretRef) (eq $tls .Values.ownerPublication.clientSecretRef) }}{{ fail "Desktop TLS must use a separate API-only server identity Secret" }}{{ end -}}
{{- else if $desktop.tlsSecretRef }}{{ fail "disabled Desktop qualification must not name a TLS Secret" }}
{{- end -}}
{{- $publication := .Values.ownerPublication -}}
{{- if $publication.enabled -}}
{{- if or (not .Values.api.enabled) (not .Values.results.enabled) (not (regexMatch "^sha256:[a-f0-9]{64}$" $publication.binding)) (not $publication.approverServiceIP) (not $publication.statusServiceIP) (eq $publication.approverServiceIP $publication.statusServiceIP) (not $publication.clientSecretRef) (not $publication.publicationNamespace) (not $publication.publicationRelease) (not (hasPrefix "delegrove-trusted-" $publication.publicationNamespace)) (eq $publication.publicationNamespace .Release.Namespace) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" $publication.approverServiceIP)) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" $publication.statusServiceIP)) }}{{ fail "publication requires retained results, exact separate private actors and independent API client Secret" }}{{ end -}}
{{- $client := $publication.clientSecretRef -}}
{{- if or (eq $client $migration) (eq $client $api) (eq $client $oidc) (eq $client .Values.database.workerSecretRef) (eq $client .Values.broker.vaultTokenSecretRef) (eq $client .Values.results.keyringSecretRef) (eq $client .Values.ingress.tlsSecretRef) (eq $client $management.clientSecretRef) }}{{ fail "publication client Secret must be independent" }}{{ end -}}
{{- if and $management.enabled (or (eq $publication.approverServiceIP $management.serviceIP) (eq $publication.statusServiceIP $management.serviceIP)) }}{{ fail "publication private listeners must differ from owner management" }}{{ end -}}
{{- range concat .Values.database.egress .Values.apiEgress -}}
{{- if eq (int .port) 9444 }}{{ fail "publication egress must use only exact private actor pod selectors" }}{{ end -}}
{{- end -}}
{{- else if or $publication.binding $publication.approverServiceIP $publication.statusServiceIP $publication.clientSecretRef $publication.publicationNamespace $publication.publicationRelease }}{{ fail "disabled owner publication must not name actor identities" }}
{{- end -}}
{{- end -}}
{{- define "delegrove.dbEnv" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ . | quote }}
      key: database-url
{{- end -}}
{{- define "delegrove.trustEnv" -}}
- name: SSL_CERT_FILE
  value: /trust/ca-bundle.pem
{{- end -}}
{{- define "delegrove.trustMount" -}}
- name: trust-bundle
  mountPath: /trust
  readOnly: true
{{- end -}}
{{- define "delegrove.trustVolume" -}}
- name: trust-bundle
  configMap:
    name: {{ .Values.trustBundleConfigMap | quote }}
    items:
      - key: ca-bundle.pem
        path: ca-bundle.pem
{{- end -}}
