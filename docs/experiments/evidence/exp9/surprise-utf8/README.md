# Raw output for the UnicodeDecodeError finding

`raw-tls12-only.{bin,txt}` and `raw-browser-like.{bin,txt}` are the `openssl s_client -trace` output (client
`pqgh-client:0.1`) against nginx 1.29.8 with the `s1-nginx-intermediate` config, captured 2026-12-10. In the
`tls12-only` capture, `ALPN protocol: h2` is negotiated and the bytes
`00 00 12 04 00 00 00 00 00 00 03 00 00 00 80 ...` (an HTTP/2 SETTINGS frame, `MAX_CONCURRENT_STREAMS` = 128) are
printed raw at offset 14762, which is not valid UTF-8 (byte `0x80` at offset 14773).

The `Master-Key`, `Session-ID` and `Session-ID-ctx` values were replaced by zeros of the same length before
committing. They belong to a throwaway session between two containers on an isolated network with a throwaway
certificate, so they were not real secrets, but the repository's secret scanner flags that pattern and I did not
bypass it. Nothing else was changed, and the offsets above are unaffected.
