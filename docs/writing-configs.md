# Writing and adding configs

## What the harness provides

- A throwaway self-signed certificate mounted at `/etc/pqgh/`: `site.crt`, `site.key`, and
  `site.pem` (certificate and key together, for HAProxy).
- Your config mounted as the gateway's main config: `/etc/nginx/nginx.conf` or
  `/usr/local/etc/haproxy/haproxy.cfg`.
- No network. The gateway runs as root.

So a self-contained test config references `/etc/pqgh/site.crt` and `site.key` (or `site.pem`) and
listens on any port, for example 8443.

## Real configs

A real config usually needs more than the one file. A manifest next to it supplies the rest:

```yaml
configs:
  - id: edge-staging
    path: edge/nginx.conf
    gateway: nginx              # optional; inferred from extension and content
    port: 443                   # needed if the TLS port is not auto-detected or there are several
    source: internal            # free text
    license: Proprietary        # required for anything you plan to publish
    provision_certs: true       # mount the throwaway cert at every cert path the config names
    add_hosts: [backend, cache] # upstream names; resolved to 127.0.0.1
    mounts:
      - ./conf.d:/etc/nginx/conf.d:ro      # host path is relative to the manifest
    tmpfs: [/run/haproxy]       # a directory the config expects to exist
    notes: Staging edge, TLS terminated here.
```

Use `pq-gateway-harness validate <dir>` first. It lists the detected gateway, TLS port, explicit
group lists and any problem, and starts nothing.

## Configs that will not start

Each gets a diagnosis with a category, responsibility, confidence and suggested action; see
[diagnostics.md](diagnostics.md). A path that the official image does not have either (for example
`/etc/haproxy/errors/400.http`) is an environment/path-portability limitation, not an image defect.

These are reported with a root-cause category, not skipped silently:

| Category | Usual fix |
|---|---|
| `missing_include`, `missing_lua`, `missing_file` | `mounts:` |
| `missing_certificate` | reference `/etc/pqgh/...` or `provision_certs: true` |
| `unresolved_upstream` | `add_hosts:` |
| `unix_socket_runtime_dir` | `tmpfs:` for the directory |
| `unrendered_template` | render the template, then test the output |
| `unknown_directive`, `unsupported_module` | use an image that has the module: `--image nginx=your/image` |
| `tls_library_limitation` | the image's TLS library cannot do it; see `diagnose` |

## Contributing a config to this repository

Only synthetic configs or configs with an explicit, compatible licence. State `source` and
`license` in the manifest. Never include real hostnames, customer names, private addresses, keys or
certificates. If in doubt, rewrite it from scratch to show the same behaviour.
