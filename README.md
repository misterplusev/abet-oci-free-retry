# abet-oci-free-retry

Zero-cost (`$0.00/mo`) Always-Free OCI Resource Manager perpetual capacity retry workflow for `abet-vm2` (`VM.Standard.A1.Flex`, 2 OCPU / 12 GB RAM, `us-sanjose-1`).

- **Strict Always-Free Guard:** Checks live compute instances first and immediately exits if any `A1` instance already exists (never launches a paid or duplicate VM).
- **Zero Secrets in Code:** All OCI signing parameters (`OCI_USER_OCID`, `OCI_TENANCY_OCID`, `OCI_FINGERPRINT`, `OCI_PRIVATE_KEY_PEM`, `OCI_STACK_ID`, optional `DISCORD_WEBHOOK_URL`) live exclusively in GitHub Encrypted Secrets.
- **Rate-Limit Safe:** Runs every 10 minutes via GitHub Actions with 2 spaced attempts (90s gap) and backs off immediately on HTTP 429.
