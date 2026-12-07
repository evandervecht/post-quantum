# Getting started

In this tutorial you scan one host, turn the result into a CBOM and a register, and read both. It takes about ten minutes. You need Python 3.9 or later, and a host you're allowed to scan: use one of your own, or a public site you only probe once.

## 1. Get the code

```sh
git clone https://github.com/evandervecht/post-quantum.git
cd post-quantum
pip install cryptography   # optional: gives certificate key sizes and signatures
```

## 2. Scan one host

```sh
python3 src/pqc_discover.py scan --targets your-host.example --ports 443 --out findings.json
```

Each open service prints one line: the protocol, the certificate key and `[quantum-vulnerable]` or `[ok]`. The result is saved in `findings.json`.

## 3. Add what a plain scan can't see (optional)

If you have Go 1.27 or later, build pqcheck and add its verdict for the same host:

```sh
./install.sh
python3 src/pqc_discover.py pqcheck probe --targets your-host.example --out findings.json --merge
```

You now get a family (`pq-hybrid`, `elliptic`, `rsa` and so on), a score out of 100, and whether the host still accepts old protocols.

## 4. Write the CBOM and the register

```sh
python3 src/pqc_discover.py cbom     --in findings.json --out cbom.json
python3 src/pqc_discover.py register --in findings.json --out register.csv
```

## 5. Read them

Open `register.csv` in a spreadsheet. Each row is one place where cryptography lives.

- **Algorithm** and **Quantum-vulnerable?** are filled by the scan.
- **Observed** holds the protocol, cipher, expiry and, if you ran pqcheck, its verdict and the first action it suggests. **Notes** is yours.
- **Mosca slack (yrs)** and **Mosca verdict** appear once X and Y are filled in and you run `register` again. A verdict of `Migrate now` means X + Y is longer than the years you assume until a quantum computer can break the algorithm (`--z`, default 10).
- **ID** is a stable key for the row. Keep it: it's how the next scan finds your answers again.
- **Secrecy yrs (X)**, **Migrate yrs (Y)**, **Owner** and **Priority** are empty on purpose: those need a person who knows the system.

## 6. Scan again without losing your answers

Fill in X, Y, owner and priority, save, then run the scan and the same `register` command again. The file is updated in place: observations refresh, your columns stay, and rows the scan didn't see are kept. Then give the CBOM your answers:

```sh
python3 src/pqc_discover.py cbom --in findings.json --register register.csv --out cbom.json
```

Open `cbom.json` to see one `cryptographic-asset` per distinct algorithm, with where it was observed and a `pqc:quantumVulnerable` property.

## Next

[Scan a whole network](../how-to/scan-a-network.md), or read [how PQC Discovery works](../explanation/how-pqc-discovery-works.md) to see why secrecy lifetime decides what to migrate first.
