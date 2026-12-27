# Security policy

Delegrove is an early development scaffold, not a production-ready multi-tenant or isolated agent runtime. Only the latest development branch is maintained at this time.

## Reporting security issues

Use GitHub's [private vulnerability reporting](https://github.com/NLstn/delegrove/security/advisories/new) if available, or contact the maintainer privately through an existing trusted channel.

Do not disclose vulnerabilities, exploit details, credentials, or confidential repository data in a public issue or pull request. Include affected versions, a sanitized reproduction, expected impact, and any suggested mitigation.

## Development boundaries

Do not expose the unauthenticated control plane to the network. The experimental Docker runner is not a hardened sandbox; use disposable credentials and public test repositories only. See [the architecture roadmap](docs/architecture.md) for planned security controls.
