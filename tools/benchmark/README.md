# NAQB benchmark

Measures how much of a curated **ground-truth** set the platform's parsed results cover against the
lab (OWASP Juice Shop + vsftpd + Samba), and lists vulnerability findings that matched no expected
signal so a tester can triage them (a precision indicator).

## Run it

1. Scan the lab into one project — easiest is the **recon pipeline** on `10.10.0.5`, plus `ftp-scan`
   on `10.10.0.6` and `enum4linux-ng`/`netexec` on `10.10.0.7`.
2. Get the project's UUID (from the project URL, or Supabase Studio).
3. With the worker's env (`SUPABASE_URL`, `SUPABASE_SECRET_KEY`) in scope:

   ```bash
   node tools/benchmark/benchmark.mjs --project <PROJECT_UUID>
   ```

It writes `tools/benchmark/out/benchmark.md` and `benchmark.json`, and prints a one-line summary:

```
Coverage: 9/10 (90.0%) · 214 results, 31 vulns, 7 to triage
```

## What it reports

- **Coverage** — expected signals detected / total (a recall proxy against the ground-truth set).
- **Per-signal table** — which expected issues were found and how many results matched each.
- **Unmatched vulnerabilities** — vulnerability-class results that matched no expected signal. These
  are *not* automatically false positives; they are the set a tester should confirm — exactly the
  result→finding triage the Findings tab exists for.

## Ground truth

`expected-juice-shop.json` lists the signals. Each `match` is checked (case-insensitive) against a
result's `kind`, `port`, `tool`/`toolRegex`, and `valueRegex` (over value + title). Edit it to add
signals or point the benchmark at a different lab with `--expected <file>`.
