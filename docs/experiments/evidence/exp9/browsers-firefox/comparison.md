# Firefox ClientHellos vs synthetic profiles (experiment 9)

Browser: Mozilla Firefox 162.0 (Mozilla's official download), headless, three launches, 9 ClientHellos with SNI `localhost`. Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7.

| | Firefox | `browser-like` | `hybrid-eager` |
|---|---|---|---|
| Hello bytes on the wire | [1887] (all 9 hellos) | 1484 | 1480 |
| Cipher suites offered | [15] | 3 | 3 |
| supported_groups | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1', 'secp521r1'] | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519'] |
| Key shares (bytes) | [('X25519MLKEM768', 1216), ('X25519', 32), ('secp256r1', 65)] | [('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] |
| supported_versions | ['0x0304', '0x0303'] | ['0x0304'] | ['0x0304'] |
| GREASE present | [False] | False | False |
| Extension count | [17] | 12 | 12 |
| Distinct extension orders across Firefox's 9 hellos | 1 | 1 (fixed) | 1 (fixed) |

- In Firefox's hellos and not in `browser-like`: ['0x001c', '0x0022', 'encrypted_client_hello', 'renegotiation_info', 'signed_certificate_timestamp', 'status_request']
- In `browser-like` and not in any Firefox hello: ['0x0016']
- Firefox extension order: ['server_name', 'extended_master_secret', 'renegotiation_info', 'supported_groups', 'ec_point_formats', 'session_ticket', 'alpn', 'status_request', '0x0022', 'signed_certificate_timestamp', 'key_share', 'supported_versions', 'signature_algorithms', 'psk_key_exchange_modes', '0x001c', 'compress_certificate', 'encrypted_client_hello']

