"""Classify why a gateway config did not start, from the gateway's own error text."""

from __future__ import annotations

import re
from dataclasses import dataclass

CATEGORIES = {
    "missing_include": "a file named by an include or similar directive does not exist",
    "missing_certificate": "a certificate or key file named in the config does not exist",
    "missing_dhparam": "a Diffie-Hellman parameter file does not exist",
    "missing_lua": "a Lua script or module does not exist",
    "missing_errorfile": "an errorfile named in the config does not exist",
    "missing_file": "a file named in the config does not exist",
    "unknown_directive": "the gateway build does not recognise a directive or keyword",
    "unsupported_module": "a directive that belongs to a module this image does not include",
    "unix_socket_runtime_dir": "a UNIX socket path points into a directory that does not exist",
    "unix_socket_permission": "a UNIX socket could not be created because of permissions",
    "unrendered_template": "the file still contains template placeholders and was never rendered",
    "bind_conflict": "a listen address is already in use",
    "bind_permission": "the process may not bind a listen address",
    "unresolved_upstream": "an upstream or server host name does not resolve in the test network",
    "missing_runtime_user": "the config names an operating-system user that does not exist",
    "tls_library_limitation": "the linked TLS library rejected a group, cipher or provider setting",
    "invalid_directive_usage": "a directive was used in the wrong place or with bad arguments",
    "no_tls_listener": "no TLS listener was found, so there is nothing to probe",
    "ambiguous_tls_port": "several TLS ports were found; say which one to probe",
    "port_not_listening": "the gateway started but never accepted connections on the TLS port",
    "unclassified": "the failure did not match a known pattern; read the saved log",
}

MODULE_PREFIXES = (
    "brotli",
    "lua_",
    "more_",
    "geoip",
    "headers_more",
    "vhost_traffic",
    "fancyindex",
    "modsecurity",
    "naxsi",
    "pagespeed",
    "upload_",
    "echo_",
    "set_misc",
    "srcache",
)

# (gateway or None for both, regex, category). First match wins.
RULES: list[tuple[str | None, str, str]] = [
    ("nginx", r'unknown directive "([^"]+)"', "unknown_directive"),
    ("nginx", r"BIO_new_file\([^)]*dhparam", "missing_dhparam"),
    ("nginx", r"ssl_dhparam", "missing_dhparam"),
    ("nginx", r"cannot load certificate[^\n]*(No such file|BIO_new_file)", "missing_certificate"),
    ("nginx", r'BIO_new_file\("[^"]+"\) failed', "missing_certificate"),
    ("nginx", r'open\(\) "[^"]+\.lua" failed', "missing_lua"),
    ("nginx", r'open\(\) "[^"]+" failed \(2: No such file', "missing_include"),
    (
        "nginx",
        r"no files? (?:found|matches?) .*include|include .* matches no files",
        "missing_include",
    ),
    ("nginx", r"host not found in (?:upstream|resolver) ", "unresolved_upstream"),
    ("nginx", r"getpwnam\(", "missing_runtime_user"),
    (
        "nginx",
        r"SSL_CTX_set1_curves_list|SSL_CTX_set_cipher_list|cannot be set|invalid curve",
        "tls_library_limitation",
    ),
    ("nginx", r"Address already in use", "bind_conflict"),
    ("nginx", r"Permission denied", "bind_permission"),
    (
        "nginx",
        r"not allowed here|invalid parameter|unexpected \"|invalid number of arguments|directive .* is duplicate|unknown (?:log )?format",
        "invalid_directive_usage",
    ),
    ("haproxy", r"error in Lua file|lua-load.*(cannot open|No such file)", "missing_lua"),
    (
        "haproxy",
        r"errorfile[^\n]*(error opening|No such file|unable to open|cannot open)",
        "missing_errorfile",
    ),
    ("haproxy", r"ssl-dh-param-file[^\n]*(unable to load|No such file)", "missing_dhparam"),
    (
        "haproxy",
        r"unable to stat SSL certificate|unable to load SSL (?:private key|certificate)|no SSL certificate specified|crt-list[^\n]*No such file",
        "missing_certificate",
    ),
    (
        "haproxy",
        r"cannot bind UNIX socket[^\n]*(No such file or directory)",
        "unix_socket_runtime_dir",
    ),
    (
        "haproxy",
        r"cannot bind UNIX socket[^\n]*Permission denied|unix.*Permission denied",
        "unix_socket_permission",
    ),
    ("haproxy", r"unknown provider|ssl-provider", "unsupported_module"),
    ("haproxy", r"unknown keyword '([^']+)'", "unknown_directive"),
    (
        "haproxy",
        r"could not resolve address|unable to resolve|cannot resolve",
        "unresolved_upstream",
    ),
    (
        "haproxy",
        r"cannot find (?:user|group) id for|unknown (?:user|group) name",
        "missing_runtime_user",
    ),
    (
        "haproxy",
        r"unable to set SSL (?:cipher list|curves|groups)|invalid (?:curve|group)|failed to set (?:curves|groups)",
        "tls_library_limitation",
    ),
    (
        "haproxy",
        r"failed to open|unable to open|cannot open|No such file or directory",
        "missing_file",
    ),
    ("haproxy", r"Address already in use", "bind_conflict"),
    ("haproxy", r"cannot bind socket[^\n]*Permission denied|Permission denied", "bind_permission"),
    (
        "haproxy",
        r"parsing \[[^\]]+\]|error detected while parsing|expects|missing or unparsable",
        "invalid_directive_usage",
    ),
]


@dataclass(frozen=True)
class FailureInfo:
    category: str
    summary: str  # the single most relevant line from the gateway output
    hint: str

    def to_dict(self) -> dict[str, str]:
        return {"category": self.category, "summary": self.summary, "hint": self.hint}


HINTS = {
    "missing_include": "Mount the included files with the manifest 'mounts:' field.",
    "missing_certificate": (
        "Reference /etc/pqgh/site.crt and site.key (haproxy: site.pem), or set "
        "'provision_certs: true' to mount the throwaway certificate at the referenced paths."
    ),
    "missing_dhparam": "Mount a dhparam file or remove the directive for the test.",
    "missing_lua": "Mount the Lua files with 'mounts:' or remove them for the test.",
    "missing_errorfile": (
        "Mount the error files with 'mounts:'. Run 'diagnose' to see which paths exist in the image."
    ),
    "missing_file": "Mount the file with 'mounts:'.",
    "unknown_directive": "The image may be too old or built without this feature. Check the exact error.",
    "unsupported_module": "Use an image that includes the module, with --image gateway=your/image.",
    "unix_socket_runtime_dir": "Add 'tmpfs: [/run/haproxy]' to the manifest entry to create the directory.",
    "unix_socket_permission": "Check the socket path and the user the gateway runs as.",
    "unrendered_template": "Render the template first (envsubst, ansible, helm) and test the output.",
    "bind_conflict": "Another listener in the same config uses this port.",
    "bind_permission": "The harness runs the gateway as root; check for a 'user' directive and the port.",
    "unresolved_upstream": "Add 'add_hosts: [name]' to the manifest entry (resolves to 127.0.0.1).",
    "missing_runtime_user": "Use an image where the user exists, or change the user directive for the test.",
    "tls_library_limitation": (
        "The TLS library in this image rejected the setting. For ML-KEM groups this usually means "
        "the library is older than OpenSSL 3.5. Run 'diagnose' for this image."
    ),
    "invalid_directive_usage": "Compare the directive and its context against the gateway docs.",
    "no_tls_listener": "Add a TLS listener, or set 'port' in the manifest if it is not auto-detected.",
    "ambiguous_tls_port": "Set 'port' in the manifest entry (or --port) to the TLS port to probe.",
    "port_not_listening": "The gateway process is running but the TLS port never answered.",
    "unclassified": "Read the saved log under logs/.",
}


def _best_line(text: str, match: re.Match[str]) -> str:
    start = text.rfind("\n", 0, match.start()) + 1
    end = text.find("\n", match.end())
    return text[start : end if end != -1 else len(text)].strip()[:300]


def classify_failure(gateway: str, text: str) -> FailureInfo:
    """Map gateway output to a root-cause category. Never hides the original line."""
    for rule_gateway, pattern, category in RULES:
        if rule_gateway not in (None, gateway):
            continue
        match = re.search(pattern, text, re.I)
        if not match:
            continue
        if category == "unknown_directive" and gateway == "nginx":
            name = match.group(1)
            if name.startswith(MODULE_PREFIXES):
                category = "unsupported_module"
        return FailureInfo(category, _best_line(text, match), HINTS[category])
    last = next((ln.strip() for ln in reversed(text.splitlines()) if ln.strip()), "")
    return FailureInfo("unclassified", last[:300], HINTS["unclassified"])
