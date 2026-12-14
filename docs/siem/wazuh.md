# Wazuh

Two ways to get Pastegate events into Wazuh:

- **(a) Syslog** to the Wazuh manager (`syslog` integration).
- **(b) File** on the Pastegate host, read by the Wazuh agent (`file` integration).
  Recommended when a Wazuh agent runs on the Pastegate host: the agent connection is
  encrypted and buffers events, and each line is plain JSON.

Both deliver the document described in [schema.md](schema.md). Wazuh decodes JSON
natively; the field names in rules are the JSON paths with dots, for example
`event.action`, `pastegate.severity`, `pastegate.device_hash`, `url.domain`,
`rule.id`. In alerts and in the Wazuh indexer the decoded fields appear under `data.`
(for example `data.event.action`).

The examples below are starting points. Test decoders and rules with `wazuh-logtest`
on the manager, using the lines from [examples/](examples/).

## (a) Syslog to the Wazuh manager

Wazuh's remote syslog listener (`wazuh-remoted`) accepts syslog over TCP and UDP, but
not over TLS. Choose one of these:

| Setup | Pastegate integration | Encrypted |
|---|---|---|
| Plain TCP to `wazuh-remoted`, only inside a trusted network | transport `tcp`, framing `lf` | no |
| TLS to a relay on the manager (stunnel), relay forwards to `wazuh-remoted` on localhost | transport `tls`, framing `lf` | yes, up to the manager |
| TLS to rsyslog on the manager or an agent host, rsyslog writes the JSON to a file, the Wazuh agent or manager reads it as in (b) | transport `tls`, framing `octet` (default) or `lf` | yes |

Use framing `lf` whenever `wazuh-remoted` receives the messages: it separates TCP
messages by line feed. UDP is possible but not recommended (cleartext, no delivery
confirmation, findings are cut off above 2048 bytes).

Pastegate marks TCP and UDP integrations as `insecure_transport` in their health.

### Plain TCP

`/var/ossec/etc/ossec.conf` on the manager, inside `<ossec_config>`:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>tcp</protocol>
  <!-- IP address of the Pastegate server, as the manager sees it -->
  <allowed-ips>192.0.2.10/32</allowed-ips>
</remote>
```

Restart the manager: `systemctl restart wazuh-manager`.

Pastegate integration: kind `syslog`, host = Wazuh manager, port `514`, transport
`tcp`, framing `lf`. Keep the app name `pastegate` (the decoder below relies on it).

### TLS with stunnel in front of wazuh-remoted

Let `wazuh-remoted` listen on TCP 514 with `<allowed-ips>127.0.0.1/32</allowed-ips>`
(and `<local_ip>127.0.0.1</local_ip>` if it must not be reachable from outside), and run
stunnel on the manager:

```ini
; /etc/stunnel/pastegate.conf
[pastegate-syslog]
accept  = 6514
connect = 127.0.0.1:514
cert    = /etc/stunnel/wazuh-manager.crt
key     = /etc/stunnel/wazuh-manager.key
; optional: require a client certificate from Pastegate
; CAfile = /etc/stunnel/pastegate-client-ca.crt
; verifyChain = yes
```

Pastegate integration: transport `tls`, port `6514`, framing `lf`. Pastegate verifies
the certificate and the host name; if the certificate is not signed by a public CA,
enter its CA certificate (or the self-signed certificate itself) as the CA in the
integration. For mutual TLS, enter a client certificate and key in the integration.

### TLS with rsyslog writing a file

rsyslog accepts octet-counted and line-feed framing. This writes only the JSON
document (the syslog MSG) to a file, one document per line:

```
# /etc/rsyslog.d/50-pastegate.conf
global(
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.crt"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/server.crt"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/server.key"
)
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
template(name="pastegate-msg" type="string" string="%msg%\n")
ruleset(name="pastegate") {
  action(type="omfile" file="/var/log/pastegate-relay/events.jsonl" template="pastegate-msg")
}
input(type="imtcp" port="6514" ruleset="pastegate")
```

Needs the `rsyslog-gnutls` package. A Pastegate message is at most about 7 KB, below
rsyslog's default `maxMessageSize` of 8 KB. Then read
`/var/log/pastegate-relay/events.jsonl` with `log_format json` as in (b), and rotate it
with a logrotate `postrotate` that sends `HUP` to rsyslog.

### Decoder for syslog messages

A message received by `wazuh-remoted` looks like
[examples/blocked_hard.syslog.txt](examples/blocked_hard.syslog.txt): an RFC 5424
header, then the JSON document. The built-in `json` decoder only matches logs that
start with `{`. This decoder skips the header and decodes the rest as JSON.

`/var/ossec/etc/decoders/local_decoder.xml`:

```xml
<!-- Pastegate over syslog: "... pastegate - <action> - {json}".
     Adjust "pastegate" if you changed the app name of the integration. -->
<decoder name="pastegate-syslog">
  <prematch> pastegate - \S+ - </prematch>
  <plugin_decoder offset="after_prematch">JSON_Decoder</plugin_decoder>
</decoder>
```

If your Wazuh version already strips the syslog header, the built-in `json` decoder
takes the message instead. The rules below accept both decoders.

## (b) File and the Wazuh agent

Pastegate integration: kind `file`, file name for example `events.jsonl`. The file is
`/var/log/pastegate/events.jsonl` on the Pastegate host (`SIEM_FILE_DIR`); for a
container installation it is the same path on the host (bind mount).

Agent configuration on the Pastegate host (`/var/ossec/etc/ossec.conf`, or the
`agent.conf` of its group on the manager):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/pastegate/*.jsonl</location>
</localfile>
```

Restart the agent: `systemctl restart wazuh-agent`. The agent runs as root and can read
the directory (`0750`, service user) and the files (`0640`).

### Rotation

Pastegate checks before every batch whether the file behind the path changed and opens
the path again if it did. Rotation must rename the file and create a new one
(`create`); `copytruncate` is not supported. A native `install.sh` installs this file
as `/etc/logrotate.d/pastegate`:

```
/var/log/pastegate/*.jsonl {
    su pastegate pastegate
    daily
    maxsize 100M
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    create 0640 pastegate pastegate
}
```

For a container installation `install.sh` does not install it, and the file grows until
it is rotated. Use the same template
with the owner of `/var/log/pastegate` on the host (UID 10001, the user of the
container) in `su` and `create`. `delaycompress` keeps the previous file uncompressed
for one cycle, so the agent can finish reading it.

## Rules

`/var/ossec/etc/rules/local_rules.xml`. Rule IDs 100000 and up are examples from the
range for local rules; change them if they collide with your own rules. Levels are
suggestions.

```xml
<group name="pastegate,">

  <!-- Base: one rule per decoder, both without alert -->
  <rule id="100000" level="0">
    <decoded_as>json</decoded_as>
    <field name="event.module">^pastegate$</field>
    <description>Pastegate event (JSON)</description>
  </rule>

  <rule id="100001" level="0">
    <decoded_as>pastegate-syslog</decoded_as>
    <field name="event.module">^pastegate$</field>
    <description>Pastegate event (syslog)</description>
  </rule>

  <!-- Every Pastegate event -->
  <rule id="100002" level="3">
    <if_sid>100000,100001</if_sid>
    <description>Pastegate: paste $(event.action) on $(url.domain), rule $(rule.id)</description>
  </rule>

  <!-- Test document queued from the Pastegate dashboard -->
  <rule id="100003" level="3">
    <if_sid>100002</if_sid>
    <field name="event.dataset">^pastegate.test$</field>
    <description>Pastegate: test document</description>
  </rule>

  <!-- Paste on a website with a hard block domain rule -->
  <rule id="100010" level="10">
    <if_sid>100002</if_sid>
    <field name="event.action">^blocked_hard$</field>
    <description>Pastegate: paste blocked on hard-blocked website $(url.domain), rule $(rule.id)</description>
  </rule>

  <!-- Highest finding is critical, warning shown and paste stopped -->
  <rule id="100011" level="10">
    <if_sid>100002</if_sid>
    <field name="pastegate.severity">^critical$</field>
    <field name="event.action">^blocked$</field>
    <description>Pastegate: critical finding $(rule.id) blocked on $(url.domain)</description>
  </rule>

  <!-- Critical finding pasted anyway -->
  <rule id="100012" level="12">
    <if_sid>100002</if_sid>
    <field name="pastegate.severity">^critical$</field>
    <field name="event.action">^allowed$</field>
    <description>Pastegate: critical finding $(rule.id) pasted anyway on $(url.domain)</description>
  </rule>

  <!-- Many events from one device: 10 within 10 minutes -->
  <rule id="100020" level="10" frequency="10" timeframe="600">
    <if_matched_sid>100002</if_matched_sid>
    <same_field>pastegate.device_hash</same_field>
    <description>Pastegate: many paste warnings from one device ($(pastegate.device_hash))</description>
  </rule>

</group>
```

Notes:

- `rule.id`, `event.severity` and `pastegate.severity` describe the highest finding.
  All findings are in the array `pastegate.findings`; write rules on the top finding
  where possible.
- Events can arrive twice (at-least-once delivery). A duplicate counts twice in the
  frequency rule. `event.id` is the same in both copies.
- `pastegate.device_hash` is pseudonymous. To find the person, an itsec or infosec user
  reveals the identity in the Pastegate dashboard (audited).
