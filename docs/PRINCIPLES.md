# Antipastar principles

These rules apply to every change. A change that breaks one of them needs an ADR that says so and why.

1. **Protection never stops.** The extension warns locally whatever happens to the server, the plan or the network.
2. **Nothing leaves the device by default.** Standalone sends nothing. With a server, the organisation decides how much is sent (reporting levels), and the lowest setting wins. Pasted text never leaves the browser.
3. **The operator never sees tenant data.** Not with approval, not temporarily, not for support. Platform roles see organisation metadata only, enforced by the database.
4. **Isolation is enforced twice.** Application filter and row-level security, each tested to hold alone.
5. **Self-hosted is first-class.** Every feature works self-hosted. Only signup and billing exist only in the hosted service. Updates need no manual configuration. No telemetry, no licence checks, no calls to the maintainer.
6. **Any admin can set it up.** Safe defaults without required choices, guided setup that checks each step, copy buttons instead of typing, error messages that say what to do. A usability test with someone new to Antipastar before each release.
7. **Local settings never weaken the organisation.** A user can make protection stricter, never looser than the organisation's policy.
8. **Every security-relevant action is audited** and visible to the organisation it concerns.
9. **No surprises on update.** Defaults of existing installations do not change silently; upgrades are tested with real data in CI.
10. **Everything in the public repository is in English**, written in plain, direct language.
