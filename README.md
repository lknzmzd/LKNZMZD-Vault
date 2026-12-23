# LKNZMZD Vault

Experimental local-first encrypted vault. Not independently audited; do not use as the sole copy of critical secrets.

Deploy via Cloudflare Pages, framework None, no build command, output directory `public`. Target: vault.lknzmzd.com.

Design: Web Crypto AES-256-GCM, PBKDF2-SHA-256 with 600000 iterations, random salt and fresh 96-bit IV per encryption. IndexedDB stores encrypted envelopes only. No analytics, external scripts or cloud synchronization. A forgotten passphrase cannot be recovered. Browser compromise, malicious deployments and extensions can expose unlocked data. Keep encrypted backups. Public source does not mean public vault contents.
