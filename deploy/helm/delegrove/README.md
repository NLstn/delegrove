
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
