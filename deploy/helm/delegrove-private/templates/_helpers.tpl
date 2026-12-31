{{- define "private.name" -}}{{ printf "%s-private" .Release.Name }}{{- end -}}
{{- define "private.labels" -}}
app.kubernetes.io/name: delegrove-private
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{- define "private.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}
{{- define "private.validate" -}}
{{- if or (gt (len .Release.Name) 37) (not (hasPrefix "delegrove-trusted-" .Release.Namespace)) }}{{ fail "use a distinct delegrove-trusted-* namespace and release name at most 37 characters" }}{{ end -}}
{{- if or (ne .Values.mode "disposable-private") (not .Values.confirmDisposable) }}{{ fail "explicit disposable-private mode and confirmDisposable required" }}{{ end -}}
{{- if and (eq .Values.agentRunMode "interactive-v1") .Values.control.textCatalogSecretRef }}{{ fail "reserved interactive mode does not admit a text catalog" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9.:/_-]*@sha256:[a-f0-9]{64}$" .Values.image) }}{{ fail "immutable image digest required" }}{{ end -}}
{{- if or (not .Values.trustedNodePool) (not .Values.observationsClaim) (not .Values.gatewayNamespace) (eq .Release.Namespace .Values.gatewayNamespace) (hasPrefix "kube-" .Values.gatewayNamespace) (hasPrefix "delegrove-sandbox-" .Values.gatewayNamespace) (hasPrefix "delegrove-workspace-control-" .Values.gatewayNamespace) }}{{ fail "separate trusted pool, existing observation claim and distinct protected gateway namespace required" }}{{ end -}}
{{- if not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" .Values.control.serviceIP) }}{{ fail "reserved private IPv4 control Service IP required" }}{{ end -}}
{{- $management := .Values.ownerManagement -}}
{{- if and .Values.restorableInteractive (or (ne .Values.agentRunMode "interactive-v1") (not $management.enabled)) }}{{ fail "restorable qualification requires interactive mode and dedicated owner management" }}{{ end -}}
{{- if $management.enabled -}}
{{- if or (ne .Values.agentRunMode "interactive-v1") (not $management.serviceIP) (not $management.apiNamespace) (not $management.apiRelease) (eq $management.serviceIP .Values.control.serviceIP) (eq $management.apiNamespace .Release.Namespace) (eq $management.apiNamespace .Values.gatewayNamespace) (hasPrefix "kube-" $management.apiNamespace) (hasPrefix "delegrove-sandbox-" $management.apiNamespace) (hasPrefix "delegrove-workspace-control-" $management.apiNamespace) (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" $management.serviceIP)) }}{{ fail "interactive-only separate private management Service and exact trusted API identity required" }}{{ end -}}
{{- else if or $management.serviceIP $management.apiNamespace $management.apiRelease }}{{ fail "disabled owner management must not name a Service or API" }}
{{- end -}}
{{- $refs := list (required "control configuration Secret required" .Values.control.bundleSecretRef) (required "control DB Secret required" .Values.control.databaseSecretRef) -}}
{{- if .Values.control.textCatalogSecretRef }}{{ $refs = append $refs .Values.control.textCatalogSecretRef }}{{ end -}}
{{- if .Values.worker.enabled }}{{ $refs = append $refs (required "worker configuration Secret required" .Values.worker.bundleSecretRef) }}{{ $refs = append $refs (required "worker DB Secret required" .Values.worker.databaseSecretRef) }}{{ end -}}
{{- $workers := .Values.worker -}}
{{- $zero := "00000000-0000-0000-0000-000000000000" -}}
{{- if eq $workers.holderID $zero }}{{ fail "a nonzero worker holder is required" }}{{ end -}}
{{- if and $workers.additional (or (not $workers.enabled) (not $workers.holderID)) }}{{ fail "additional workers require an enabled primary with an explicit holder ID" }}{{ end -}}
{{- $holders := list $workers.holderID -}}
{{- $names := list -}}
{{- range $workers.additional -}}
{{- if eq .holderID $zero }}{{ fail "nonzero additional worker holder required" }}{{ end -}}
{{- $holders = append $holders .holderID -}}
{{- $names = append $names .name -}}
{{- $refs = append $refs .bundleSecretRef -}}
{{- $refs = append $refs .databaseSecretRef -}}
{{- end -}}
{{- if or (ne (len $holders) (len (uniq $holders))) (ne (len $names) (len (uniq $names))) }}{{ fail "worker names and certificate holder IDs must be unique" }}{{ end -}}
{{- if ne (len $refs) (len (uniq $refs)) }}{{ fail "all control, worker, catalog and DB Secrets must be distinct" }}{{ end -}}
{{- if or (not .Values.databaseEgress) (not .Values.runnerAPIEgress) (not .Values.verificationEgress) }}{{ fail "explicit database, runner API and verification egress required" }}{{ end -}}
{{- range concat .Values.databaseEgress .Values.runnerAPIEgress -}}
{{- if or (not (regexMatch "^[0-9.]+/32$" .cidr)) (ne .protocol "TCP") }}{{ fail "database, runner API and verification require exact IPv4 TCP /32 endpoints" }}{{ end -}}
{{- end -}}
{{- range .Values.verificationEgress -}}
{{- if or (not (regexMatch "^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)" .cidr)) (not (hasSuffix "/32" .cidr)) (ne .protocol "TCP") }}{{ fail "verification endpoints must be exact private IPv4 TCP /32 canaries" }}{{ end -}}
{{- end -}}
{{- range .Values.control.upstreamEgress -}}
{{- if or (not (regexMatch "^[0-9.]+/(1[6-9]|2[0-9]|3[0-2])$" .cidr)) (ne .protocol "TCP") }}{{ fail "only explicit reviewed IPv4 TCP CIDRs /16 or narrower are supported" }}{{ end -}}
{{- end -}}
{{- range .Values.dnsEgress -}}
{{- if or (not (regexMatch "^[0-9.]+/32$" .cidr)) (ne (int .port) 53) }}{{ fail "DNS egress requires specific /32 endpoints and port 53" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- define "private.packageMount" -}}
- {name: runtime, mountPath: /package-runtime, readOnly: true}
- {name: observations, mountPath: /package-observations, readOnly: true}
{{- end -}}
{{- define "private.approvedEgress" -}}
{{- range . }}
- to:
  - ipBlock: {cidr: {{ .cidr | quote }}}
  ports:
  - {port: {{ .port }}, protocol: {{ .protocol }}}
{{- end }}
{{- end -}}

{{- define "private.verificationEndpoints" -}}
{{- $endpoints := list -}}
{{- range .Values.verificationEgress -}}
{{- $endpoints = append $endpoints (printf "%s:%d" (trimSuffix "/32" .cidr) (int .port)) -}}
{{- end -}}
{{- if ne (len $endpoints) (len (uniq $endpoints)) }}{{ fail "duplicate verification endpoint" }}{{ end -}}
{{- join "," $endpoints -}}
{{- end -}}

{{- define "private.workerComponents" -}}
{{- $components := list "worker" -}}
{{- range .Values.worker.additional -}}
{{- $components = append $components (printf "worker-%s" .name) -}}
{{- end -}}
{{- toJson $components -}}
{{- end -}}
