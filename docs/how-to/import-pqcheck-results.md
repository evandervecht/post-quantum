# Import pqcheck results

[pqcheck](https://github.com/jverhoeks/postquantum) grades live endpoints, keys, dependencies, Terraform and AWS resources. `pqc_discover.py pqcheck` runs it read-only with `--json --no-save` and merges its verdicts into `findings.json`.

## Install it once

You need [Go 1.27 or later](https://go.dev/dl/).

```sh
./install.sh
```

This builds the commit pinned in `install.sh` into `bin/pqcheck`. The script looks for the binary in `--pqcheck`, then `$PQCHECK`, then `bin/`, then your PATH.

## Run a mode

```sh
python3 src/pqc_discover.py pqcheck probe --targets example.com,ssh://bastion.internal,mx://example.com --out findings.json --merge
python3 src/pqc_discover.py pqcheck deps --targets /srv/repo --out findings.json --merge
python3 src/pqc_discover.py pqcheck terraform --targets /srv/infra --out findings.json --merge
python3 src/pqc_discover.py pqcheck cloud-aws --region eu-west-1 --out findings.json --merge
```

`probe` takes hosts and URLs (`ssh://`, `smtp://`, `mx://domain` and the other schemes pqcheck lists). `ssh`, `certs`, `terraform` and `deps` take paths or git URLs. `cloud-aws` uses your usual AWS credentials and only calls `List`, `Describe` and `Get`.

## What you get

Each result keeps pqcheck's family, 0 to 100 score, alarm flag, reasons and suggested actions. They appear in the CBOM as `pqc:pqcheckVerdict` and in the register's **Observed** column. See [Findings format](../reference/findings-format.md#pqcheck-fields).

A score of 60 with `ALARM` usually means a post-quantum handshake on a server that can still be downgraded. The family stays `pq-hybrid`; the alarm says the old protocols need switching off.

## Update the pin

`install.sh` pins a commit on purpose. pqcheck runs with your credentials, so read the upstream diff before you change `PIN`.
