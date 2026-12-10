# Chrome ClientHellos vs synthetic profiles (experiment 9)

Browser: Google Chrome 159.0.8154.58, headless, three launches, 4 ClientHellos with SNI `localhost`. Profiles: the `browser-like` and `hybrid-eager` s_client captures from experiment 7 (OpenSSL 3.5.10).

| | Chrome (4 hellos) | `browser-like` | `hybrid-eager` |
|---|---|---|---|
| Hello bytes on the wire | 1981, 2013, 2013, 1917 | 1484 | 1480 |
| Cipher suites offered | [16] | 3 | 3 |
| supported_groups | ['GREASE(0x3a3a)', 'X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519', 'secp256r1', 'secp384r1'] | ['X25519MLKEM768', 'X25519'] |
| Key shares (bytes) | [('GREASE(0x3a3a)', 1), ('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] | [('X25519MLKEM768', 1216), ('X25519', 32)] |
| supported_versions | ['GREASE(0x0a0a)', '0x0304', '0x0303'] | ['0x0304'] | ['0x0304'] |
| GREASE present | [True, True, True, True] | False | False |
| Extension count | [19] | 12 | 12 |
| Distinct extension orders across Chrome's 4 hellos | 4 of 4 (GREASE entries treated as equal) | 1 (fixed) | 1 (fixed) |

- In Chrome's hellos and not in `browser-like`: ['0xca34', 'GREASE', 'application_settings', 'encrypted_client_hello', 'renegotiation_info', 'signed_certificate_timestamp', 'status_request']
- In `browser-like` and not in any Chrome hello: ['0x0016']

