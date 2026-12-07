# Security

## Report a vulnerability

Use **Report a vulnerability** on the [Security tab](https://github.com/evandervecht/post-quantum/security/advisories/new). That stays private until a fix is out. Please don't open a public issue for it.

You'll get an answer within a week. Fixes go into the latest version only.

## What PQC Discovery touches

- **Network:** `scan` opens TCP connections to the hosts and ports you give it. `pqcheck probe` does the same, and `pqcheck cloud-aws` calls AWS `List`, `Describe` and `Get` with your credentials. Nothing is sent anywhere else.
- **Reads:** certificate files, source files and the key metadata of cloud keys. It never reads private key material on purpose. Treat everything it reads as untrusted: a target is refused if it starts with `-`, and subprocesses run with an argument list, never a shell.
- **Writes:** the output files you name (`findings.json`, `cbom.json`, `register.csv`). They hold hostnames, IPs and key fingerprints of your network, so keep them out of public repos. `.gitignore` excludes them.
- **Runs:** the `aws` and `az` CLIs for `cloudscan`, and the pqcheck binary you built with `./install.sh`.

## Dependencies

pqcheck is built from a pinned upstream commit, not downloaded as a binary. Read the upstream diff before you change the pin in `install.sh`.

CI, and every push, runs gitleaks over the whole git history and trivy over the repo.
