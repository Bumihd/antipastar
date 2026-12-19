# Masks secrets in CI output (job logs of public repositories are public).
# Usage: ... | sed -E -f scripts/ci/redact.sed
# Keeps the names, hides the values: DB_PASS=abc -> DB_PASS=<redacted>, also inside
# command lines that compose tools print (podman run -e POSTGRES_PASSWORD=...).
s/([A-Za-z0-9_]*(PASSWORD|PASSWD|PASS|SECRET|SALT|TOKEN|KEY|KEK)[A-Za-z0-9_]*[=:] ?)[^ ,;'"]+/\1<redacted>/gI
# Long hex strings wherever they stand (setup token, generated keys)
s/[0-9a-fA-F]{32,}/<redacted>/g
# Passwords in connection URLs: scheme://user:<redacted>@host
s#(://[^:/@ ]+:)[^@ ]+@#\1<redacted>@#g
