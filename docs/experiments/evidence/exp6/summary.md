| gateway | change | rep | connections | errors | last old-group start after signal (ms) | first new-group start after signal (ms) | both served for (ms) | new group >50 ms before signal | old group >500 ms after | median / p99 connection (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| nginx | hybrid-to-classical | 1 | 4134 | 0 | 95.8 | 1.0 | 94.8 | 0 | 0 | 6.7 / 7.9 |
| nginx | hybrid-to-classical | 2 | 4121 | 0 | 93.0 | 4.5 | 88.5 | 0 | 0 | 6.8 / 7.6 |
| nginx | hybrid-to-classical | 3 | 3831 | 0 | 83.5 | 1.7 | 81.7 | 0 | 0 | 6.9 / 14.7 |
| nginx | classical-to-hybrid | 1 | 3766 | 0 | 82.2 | 0.6 | 81.6 | 0 | 0 | 7.3 / 9.8 |
| nginx | classical-to-hybrid | 2 | 3984 | 0 | 93.3 | 5.1 | 88.2 | 0 | 0 | 6.9 / 8.4 |
| nginx | classical-to-hybrid | 3 | 4017 | 0 | 92.9 | 1.5 | 91.4 | 0 | 0 | 6.9 / 8.4 |
| haproxy | hybrid-to-classical | 1 | 3982 | 0 | 56.9 | 66.1 | 0 | 0 | 0 | 6.9 / 8.6 |
| haproxy | hybrid-to-classical | 2 | 3862 | 0 | 40.9 | 48.1 | 0 | 0 | 0 | 7.2 / 8.4 |
| haproxy | hybrid-to-classical | 3 | 3740 | 0 | 40.7 | 49.1 | 0 | 0 | 0 | 7.4 / 9.0 |
| haproxy | classical-to-hybrid | 1 | 3910 | 0 | 49.7 | 59.0 | 0 | 0 | 0 | 7.0 / 8.7 |
| haproxy | classical-to-hybrid | 2 | 4114 | 0 | 40.5 | 48.6 | 0 | 0 | 0 | 6.7 / 7.9 |
| haproxy | classical-to-hybrid | 3 | 3946 | 0 | 34.6 | 43.3 | 0 | 0 | 0 | 6.9 / 9.2 |
