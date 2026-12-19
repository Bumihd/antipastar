# Example documents

Generated with the renderer of the server (`render` and `to_sentinel` in
`backend/app/siem/schema.py`, `format_message` and `frame` in
`backend/app/siem/transports/syslog.py`). All values are fake. `SERVER_URL` is
`https://antipastar.example.com`; all three events come from the same device.

| File | Content |
|---|---|
| `allowed.ecs.json` | Action `allowed`: user pasted a Stripe test key anyway (medium) |
| `allowed.sentinel.json` | The same event as a Sentinel row |
| `blocked.ecs.json` | Action `blocked`: custom rule plus AWS keys (critical), integration with "include URL hash" enabled |
| `blocked.sentinel.json` | The same event as a Sentinel row |
| `blocked_hard.ecs.json` | Action `blocked_hard`: GitHub token on a website with a hard block domain rule |
| `blocked_hard.sentinel.json` | The same event as a Sentinel row |
| `blocked_hard.syslog.txt` | The exact bytes sent over TCP with `lf` framing: one RFC 5424 message plus a line feed |
| `blocked_hard.syslog-octet.txt` | The exact bytes sent over TLS with `octet` framing (the TLS default): length, space, message, no line feed |

The JSON files are pretty-printed for reading. On the wire (syslog MSG, file
transport) the document is compact JSON on one line. The file transport writes the
same document as `blocked_hard.syslog.txt` carries after `- blocked_hard - `, but
without escaping non-ASCII characters.

The syslog examples use facility `local4` (default): PRI `162` = 20 × 8 + 2 (crit,
because the highest finding is `critical`).
