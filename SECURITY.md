# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x (latest release) | yes |
| 0.1.x | no: upgrade to 1.x |

Fixes are released as a new 1.x version. Use the newest release (`:1` follows it).

## Reporting a vulnerability

Please report vulnerabilities privately: open the [Security tab](https://github.com/niclas3332/nginx-proxy-manager-extended/security) of `niclas3332/nginx-proxy-manager-extended` and click **Report a vulnerability** (GitHub private vulnerability reporting).

Do not open a public issue for a vulnerability.

Include the npme version (`npme version` or the image tag), what an attacker can do, and the steps to reproduce it. Leave out real secrets, addresses and domains of your installation. The report stays private until a fix is released; the fix is named in the [CHANGELOG](CHANGELOG.md) and, where it applies, published as a GitHub security advisory.

## Verifying releases

The container images are signed with cosign (keyless). How to verify a release or the `:main` image, and where to find the SBOM and provenance, is described in the [README](README.md#verify-the-image).
