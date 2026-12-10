| gateway | ticket keys | action | resumption accepted | group of the first session | group after the attempt | server hello carried a PSK |
|---|---|---|---|---|---|---|
| nginx | implicit-keys | restart | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| nginx | implicit-keys | reload | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| nginx | shared-cache | restart | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| nginx | shared-cache | reload | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| nginx | explicit-key | restart | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| nginx | explicit-key | reload | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| nginx | rotate-keep-old | restart-with-K2,K1 | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| nginx | rotate-drop-old | restart-with-K2 | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| nginx | control-no-change | none | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| haproxy | implicit-keys | restart | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| haproxy | implicit-keys | reload | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| haproxy | explicit-key | restart | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| haproxy | explicit-key | reload | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| haproxy | rotate-keep-old | restart-with-K2,K1 | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| haproxy | rotate-drop-old | restart-with-K2 | 0/3 | X25519MLKEM768 | X25519MLKEM768 | 0/3 |
| haproxy | control-no-change | none | 3/3 | X25519MLKEM768 | X25519MLKEM768 | 3/3 |
| haproxy | one-key-file | none | server did not start: container exited:  please supply at least 3 keys in the tls-tickets-file [ALERT]    (8) :  | | | |
