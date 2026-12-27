# FlowWeft network boundaries

The supported owner workflow uses one Linux machine. [Clone and run](../docs/engineering/CLONE_TO_RUN.md) or [verify a local distribution](../docs/release/ARTIFACTS.md). Neither path requires DNS, a public domain, a certificate or a hosted service.

| Profile | Listener | Capability |
| --- | --- | --- |
| `npm start` | Web 127.0.0.1:4173 and engine 127.0.0.1:4174 by default | Local owner workflow with embedded DuckDB and Parquet |
| `npm run dev` | 127.0.0.1:5173 | Frontend development only |
| Optional web-only unit | 127.0.0.1:4308 | Browser assets and public configuration without an engine upstream |

## Local request policy

- Use the web URL printed by the supervisor. The gateway accepts one Host header naming `127.0.0.1`, `localhost` or `[::1]` at the actual listener port. An omitted port means 80. Its engine target is a fixed HTTP origin at 127.0.0.1 with an explicit port. Never forward either owner port to another network.
- The three GET routes under `/api/v1/` are `health`, `version` and `readiness`. Send no query string or body. The [route list](../tests/fixtures/flowweft/C27/surfaces.json) also identifies six preview POST routes and two grant-protected POST routes.
- A supplied API Origin must match the local web origin, including the port. The synthetic demo write and private read require it and a scoped grant. No cross-origin API access is enabled. Public `engineEnabled` stays false. Only the owner configures private storage.
- Only recognized fingerprinted JavaScript and CSS under `/assets/` receive immutable caching. HTML, public configuration, diagnostics, API responses and errors use `Cache-Control: no-store`. Keep private files, grants and reports outside every web root.

## Verify a local launch

With the default services running, inspect the responses from the same machine.

```sh
curl -i http://127.0.0.1:4173/readyz
curl -i http://127.0.0.1:4173/api/v1/readiness
curl -i -H 'Origin: https://example.invalid' http://127.0.0.1:4173/api/v1/version
```

Expect HTTP 200 from `/readyz`, a separate engine/provider/storage report from `/api/v1/readiness`, and HTTP 403 with `invalid_origin` from the third request. All three should return `Cache-Control: no-store`.

A missing, empty or out-of-root web index blocks startup. If the index becomes unusable at runtime, `/readyz` returns 503 even while `/healthz` responds. Restore the verified web files and retry. Missing providers or an unavailable configured store also require investigation. Preview mode can report unconfigured storage.

Stop and restart the supervisor and repeat these checks. Run `node --test tests/web/network-boundaries.test.mjs` in the prepared checkout for automated boundary checks. Use the [owner installation drill](../docs/engineering/PRIVATE_INSTALL.md) for actual restart and restore behavior. Preserve committed data on failure. Never replace newer data with an older backup.

## Optional private TLS for the web-only package

These templates describe an operator-managed installation. No site, certificate, DNS record or network access is provisioned here.

1. Verify the separate `dist/release/` checksums and source revision as described in the [web runbook](../docs/engineering/WEB_RUNBOOK.md). Keep the prior verified tree for rollback. Never use the runtime archive as this service's web root.
2. Review the [systemd template](../ops/web/service.systemd). It assumes an unprivileged `flowweft-web` account, a read-only package at `/srv/flowweft/current` and Node at `/usr/bin/node`. Leave the engine URL unset. In direct loopback checks without an Origin header, expect HTTP 200 from `/readyz` and HTTP 503 from `/api/v1/readiness`.
3. If private ingress is authorized, use an operator-controlled hostname and a matching certificate trusted by the intended clients. Store its key outside the package and web root. In a separate [nginx template](../ops/web/nginx.conf.template) copy, replace the hostname and certificate paths. Restrict the TLS listener to the intended private interface and firewall boundary. The supplied `listen 443 ssl` directive alone does not do this.
4. Keep the default external deny rule. Allow only explicitly reviewed operator ranges as needed. Keep the upstream at 127.0.0.1:4308, retain cookie and authorization header stripping, and preserve cache controls. Never rewrite Origin to make a rejected request pass.
5. Validate the configured site with `nginx -t` before activation. Check certificate trust, allowed and denied clients, web readiness and the absence of engine access from the intended private network. On failure, disable ingress and restore the last verified web configuration.

TLS and an address allowlist provide no workspace grants. The [local trust model](../docs/security/THREAT_MODEL.md) excludes public engine access and shared multi-user hosting.
