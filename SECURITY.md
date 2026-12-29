# Report a vulnerability privately

Use [Report a vulnerability](https://github.com/Parsa-Emami/Flowweft/security/advisories/new) on this repository. Sign in to GitHub to submit the private report to the maintainers. If the form is unavailable, keep the details private until a confidential channel is available. Do not post vulnerability details in an issue, discussion, pull request or public log.

Include the affected commit or package identifier, Linux distribution, steps using synthetic inputs, expected and observed behavior, and the impact you observed. Omit access grants, keys, real addresses, customer information, raw captures and private reports. Keep the original evidence under your control. Never send live credentials.

## Scope

The current development target is the local Linux x86_64 owner workflow on `main`. There is no supported public OSS v1 release yet. Older commits and local archives have no published maintenance guarantee. See the [local trust model](docs/security/THREAT_MODEL.md) for the loopback, storage and private read boundaries. Public ingress and multi-user isolation are outside this profile.

For an unexpected private read or integrity failure, stop the affected operation, preserve the current workspace and revoke outstanding grants. Review the [diagnostics](ops/diagnostics.md) before restarting. For a non-sensitive usability issue, follow the [support guide](docs/release/USER_GUIDE.md#support-and-licensing).
