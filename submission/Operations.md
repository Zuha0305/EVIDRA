# Operating scope

Run ForensiX on loopback with one worker and a trusted workstation account. Anyone with local app access can read or modify cases. The host operating system controls database access, backups and disk encryption. A shared deployment would require authenticated users, case authorization, TLS and centrally enforced quotas.

## Detection validation

The original Isolation Forest measures logon activity per five-minute source window. A second signal checks successful LANL logons against a fixed account history. A user qualifies after at least five successful logons on the first collection day. A later success from an unseen source raises an alert naming the account. The history applies only to the same anonymized LANL collection. Windows CSV files retain the behavioral detector. Existing uploaded evidence retains the findings recorded at intake.

Hours 120–144 were the first labeled day following the earlier evaluation. The original forest surfaced zero of 18 matched red-team source windows. The combined detector surfaced all 18. The context rule flagged 17,484 of 1,468,627 eligible windows (1.19%). Labels cover selected red-team events. Precision and the number of false positives remain unknown. A window can contain multiple accounts. Investigators should verify the individual account, host and event before drawing conclusions.

## Resource controls and audit

The application shares one token bucket per request class across the local service. Budgets refill at 180 reads, 30 writes and 12 analysis operations per minute, with initial bursts of the same size. Upload and PDF routes consume the analysis budget. Rate exhaustion returns HTTP 429. At eight active requests the service sheds additional work with HTTP 503. Both responses include Retry-After. Multi-worker deployments multiply these in-memory budgets.

Request bodies are bounded before form parsing, including streamed uploads. Uploads accept at most 10 MiB of CSV and 100,000 records. Other writes have a 256 KiB limit. The body-read deadline is 30 seconds. The local host allowlist, browser origin checks, frame restrictions and no-store responses protect the workstation workflow. Resource limits follow [OWASP denial-of-service prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html).

New case, upload and note changes append a SHA-256-linked entry in the same SQLite transaction. The report verifies the recorded chain and original evidence hashes. Older cases start their activity history with the next recorded change. A database administrator could rewrite the chain or remove its tail. An independently stored report digest can provide an external comparison point.

## Reproduce the checks

From the repository root, use the documented Python environment. The browser test requires Microsoft Edge. Capacity checks start a temporary loopback service with a disposable database and fixed request counts.

```powershell
python -m pip install -r tests/requirements.txt
python tests/verify_investigation.py
python tests/verify_capacity.py
python -m AI_Model.training.evaluate_context "$HOME/Downloads/auth.txt.gz" "$env:TEMP/evidra-redteam.gz"
```

The capacity result records ordinary concurrent reads, overload responses, successful-request p95 latency, recovery and viewport widths in capacity.json. These local measurements cover short bursts. Sustained operation and internet-facing capacity require separate qualification.
