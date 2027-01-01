
### Optional private owner management

For the isolated synthetic interactive pilot, configure
`ownerManagement.enabled=true`, `ownerManagement.binding` for the
reviewed installation, the private control management Service IPv4
`ownerManagement.serviceIP`, the exact trusted
`ownerManagement.controlNamespace` and `ownerManagement.controlRelease`,
and an API-only `ownerManagement.clientSecretRef`. The Secret contains
`client.pem` (direct management client leaf and issuer chain),
`client.key` and `server-ca.pem` (distinct server trust roots).
A non-root init container stages these three files mode 0600 into a
private memory volume. The original Secret is not mounted into the API
runtime, worker or migration Job. The API egress rule is limited to the
exact control Pod labels in the configured namespace on TCP 9445. Match
the complementary private control chart's owner-management ingress and
test the target CNI's Service routing. Disabled values must be blank.
Shared task admission remains synthetic demo only.

`ownerManagement.restorable: true` additionally exposes the explicitly
configured disposable suspend/resume owner routes. This requires the enabled,
separately authenticated owner-management service of a restore-capable
private installation. Default remains false. Shared root task admission is
still synthetic/demo-only; a qualified retained successor is the only new
private queue admission this flag permits.

### Disposable native Desktop direct-TLS qualification

The normal preview API does not expose native Desktop routes. The isolated
installed interactive fixture can explicitly set
`desktopQualification.enabled=true` and an independent
`desktopQualification.tlsSecretRef` containing a temporary DNS-SAN server
certificate chain (`tls.crt`) and private key (`tls.key`). It is permitted
only in a `delegrove-api-installed-*` namespace, with enabled private owner
management, a reserved `*.test` or `localhost` HTTPS origin, a disposable private/loopback or reserved DNS OIDC issuer, and no demo
worker, ingress or ingress-controller namespace permission. The API still
admits only synthetic demo tasks.

The init container stages the separate public listener identity into a
private memory volume, mode 0600. The API itself terminates TLS 1.2+ on
port 8080; readiness/liveness/startup probes use HTTPS, and the Service
remains ClusterIP with no inbound NetworkPolicy allowance. The test maps
the exact reserved hostname to its loopback-only kubectl port-forward,
trusts only the fixture CA, and never accepts an asserted forwarded TLS
header. Desktop WSS and browser SSE share the existing private owner
stream capacity and signed replay client. A SIGTERM cancels hijacked
native sockets and allows their pairing cleanup to drain.

This is not a production ingress configuration. An ordinary deployed
ingress that terminates TLS and forwards plain HTTP cannot activate the
native route. A future enterprise route requires qualified TLS passthrough
or authenticated re-encryption, controlled origin, per-source upgrade
limits, multi-replica capacity and normal plugin trust qualification.

The disposable installed interactive test scales only its exact chart-created
API deployment to two ready replicas after the earlier workspace timings.
It checks the namespace, deployment and pod/replica-set identities and uses
two separate loopback-only pod port-forwards at the same trusted fixture TLS
origin. Browser approval can reach replica B for replica A's native socket;
competing owner streams must be refused in both directions. The normal
chart still declares one replica and no production ingress.
