| profile | key shares | server | path | hello bytes (wire) | handshake length | segments | ok | HRR | final group |
|---|---|---|---|---|---|---|---|---|---|
| hybrid-deferred | X25519 (32 B) | nginx | direct | 260 | 251 | 1 | 3/3 | 3/3 | X25519MLKEM768 |
| ks1-hybrid | X25519MLKEM768 (1216 B) | nginx | direct | 1444 | 1435 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-eager | X25519MLKEM768 (1216 B), X25519 (32 B) | nginx | direct | 1480 | 1471 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| browser-like | X25519MLKEM768 (1216 B), X25519 (32 B) | nginx | direct | 1484 | 1475 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| ks4-large | X25519MLKEM768 (1216 B), SecP256r1MLKEM768 (1249 B), SecP384r1MLKEM1024 (1665 B), X25519 (32 B) | nginx | direct | 4406 | 4397 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-deferred | X25519 (32 B) | nginx | mtu-1500-offload-off | 260 | 251 | 1 | 3/3 | 3/3 | X25519MLKEM768 |
| ks1-hybrid | X25519MLKEM768 (1216 B) | nginx | mtu-1500-offload-off | 1444 | 1435 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-eager | X25519MLKEM768 (1216 B), X25519 (32 B) | nginx | mtu-1500-offload-off | 1480 | 1471 | 2 | 3/3 | 0/3 | X25519MLKEM768 |
| browser-like | X25519MLKEM768 (1216 B), X25519 (32 B) | nginx | mtu-1500-offload-off | 1484 | 1475 | 2 | 3/3 | 0/3 | X25519MLKEM768 |
| ks4-large | X25519MLKEM768 (1216 B), SecP256r1MLKEM768 (1249 B), SecP384r1MLKEM1024 (1665 B), X25519 (32 B) | nginx | mtu-1500-offload-off | 4406 | 4397 | 4 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-deferred | X25519 (32 B) | haproxy | direct | 260 | 251 | 1 | 3/3 | 3/3 | X25519MLKEM768 |
| ks1-hybrid | X25519MLKEM768 (1216 B) | haproxy | direct | 1444 | 1435 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-eager | X25519MLKEM768 (1216 B), X25519 (32 B) | haproxy | direct | 1480 | 1471 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| browser-like | X25519MLKEM768 (1216 B), X25519 (32 B) | haproxy | direct | 1484 | 1475 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| ks4-large | X25519MLKEM768 (1216 B), SecP256r1MLKEM768 (1249 B), SecP384r1MLKEM1024 (1665 B), X25519 (32 B) | haproxy | direct | 4406 | 4397 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-deferred | X25519 (32 B) | haproxy | mtu-1500-offload-off | 260 | 251 | 1 | 3/3 | 3/3 | X25519MLKEM768 |
| ks1-hybrid | X25519MLKEM768 (1216 B) | haproxy | mtu-1500-offload-off | 1444 | 1435 | 1 | 3/3 | 0/3 | X25519MLKEM768 |
| hybrid-eager | X25519MLKEM768 (1216 B), X25519 (32 B) | haproxy | mtu-1500-offload-off | 1480 | 1471 | 2 | 3/3 | 0/3 | X25519MLKEM768 |
| browser-like | X25519MLKEM768 (1216 B), X25519 (32 B) | haproxy | mtu-1500-offload-off | 1484 | 1475 | 2 | 3/3 | 0/3 | X25519MLKEM768 |
| ks4-large | X25519MLKEM768 (1216 B), SecP256r1MLKEM768 (1249 B), SecP384r1MLKEM1024 (1665 B), X25519 (32 B) | haproxy | mtu-1500-offload-off | 4406 | 4397 | 4 | 3/3 | 0/3 | X25519MLKEM768 |
