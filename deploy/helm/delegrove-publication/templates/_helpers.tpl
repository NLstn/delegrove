{{- define "publication.name" -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- define "publication.labels" -}}
app.kubernetes.io/name: delegrove-publication
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{- define "publication.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: ["ALL"]}
{{- end -}}
{{- define "publication.validate" -}}
{{- if not .Values.confirmDisposable -}}{{ fail "explicit disposable publication confirmation required" }}{{- end -}}
{{- if not (regexMatch "^.+@sha256:[a-f0-9]{64}$" .Values.image) -}}{{ fail "immutable trusted image digest required" }}{{- end -}}
{{- if or (not (hasPrefix "delegrove-trusted-" .Release.Namespace)) (not .Values.trustedNodePool) (not .Values.apiNamespace) (not .Values.apiRelease) (eq .Release.Namespace .Values.apiNamespace) (hasPrefix "kube-" .Values.apiNamespace) (hasPrefix "delegrove-sandbox-" .Values.apiNamespace) (hasPrefix "delegrove-workspace-control-" .Values.apiNamespace) -}}{{ fail "dedicated trusted publication namespace and separate API identity required" }}{{- end -}}
{{- $a := .Values.approver -}}{{- $p := .Values.publisher -}}
{{- if or (not $a.serviceIP) (not $p.serviceIP) (eq $a.serviceIP $p.serviceIP) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)[0-9.]+$" $a.serviceIP)) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)[0-9.]+$" $p.serviceIP)) -}}{{ fail "two different explicit private IPv4 Service IPs required" }}{{- end -}}
{{- if or (not $a.bundleSecretRef) (not $p.bundleSecretRef) (not $a.databaseSecretRef) (not $p.databaseSecretRef) (eq $a.bundleSecretRef $p.bundleSecretRef) (eq $a.databaseSecretRef $p.databaseSecretRef) (eq $a.bundleSecretRef $a.databaseSecretRef) (eq $a.bundleSecretRef $p.databaseSecretRef) (eq $p.bundleSecretRef $a.databaseSecretRef) (eq $p.bundleSecretRef $p.databaseSecretRef) -}}{{ fail "distinct preprovisioned role bundles and database Secrets required" }}{{- end -}}
{{- if or (lt (len $p.appKeyNames) 1) (gt (len $p.appKeyNames) 16) -}}{{ fail "publisher's exact App key filenames required" }}{{- end -}}
{{- $seen := dict -}}
{{- range $name := $p.appKeyNames -}}
{{- if or (not (regexMatch "^app-[1-9][0-9]{0,18}\\.pem$" $name)) (hasKey $seen $name) -}}{{ fail "invalid or duplicate publisher App key filename" }}{{- end -}}
{{- $_ := set $seen $name true -}}
{{- end -}}
{{- if or (not .Values.databaseEgress) (not .Values.vaultEgress) (not .Values.providerEgress) -}}{{ fail "explicit DB, Vault, provider egress required" }}{{- end -}}
{{- range $entry := concat .Values.databaseEgress .Values.vaultEgress .Values.providerEgress .Values.dnsEgress -}}
{{- if or (not $entry.cidr) (eq $entry.cidr "0.0.0.0/0") (eq $entry.cidr "::/0") (not (regexMatch "/[1-9][0-9]*$" $entry.cidr)) (lt (int $entry.port) 1) (gt (int $entry.port) 65535) -}}{{ fail "bounded explicit CIDR and TCP/UDP port required" }}{{- end -}}
{{- end -}}
{{- end -}}
