# Build a CBOM and a register

Merge every scan you ran into one `findings.json` (use `--merge`), then convert it.

```sh
python3 src/pqc_discover.py cbom     --in findings.json --out cbom.json
python3 src/pqc_discover.py register --in findings.json --out register.csv
```

## The CBOM

A CycloneDX 1.7 document with one `cryptographic-asset` component per distinct algorithm, and one `library` component per library that provides it. It's compatible with the CycloneDX schema and can go to other CBOM tooling such as the PQCA CBOM Kit. Properties are listed in [Findings format](../reference/findings-format.md#cbom).

## Keep the two joined

Every finding gets a stable `ID`. It's written to `findings.json`, to the register's `ID` column and to the CBOM as `pqc:findingIds`. Two things follow:

- **Running `register` again updates your file** instead of replacing it. Observations refresh, your columns stay, and rows the scan didn't see are kept. Use `--fresh` only if you want to start over.
- **Give your answers to the CBOM:**

  ```sh
  python3 src/pqc_discover.py cbom --in findings.json --register register.csv --out cbom.json
  ```

  Each component then carries the largest X and Y, the lowest tier, the top priority and the owners of the findings behind it.

An asset keeps its ID when its algorithm changes, so migrating from RSA to ML-DSA updates the same row instead of adding one.

## The register

`register.csv` has the same columns as the [register template](../reference/cryptographic-inventory-register.csv), plus `ID` and `Observed` at the end. The scan fills what it observed. Fill these by hand:

| Column | Question to answer |
|---|---|
| Secrecy yrs (X) | How long must this data stay secret? |
| Migrate yrs (Y) | How long will moving it take? |
| Agility | Can the algorithm be swapped without a rewrite? |
| Owner, Priority | Who decides, and how soon? |

If X + Y is longer than the time until a quantum computer can break the algorithm, migrate now. That's Mosca's inequality; see [How PQC Discovery works](../explanation/how-pqc-discovery-works.md).
