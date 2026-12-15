# EVIDRA forensic investigations

The investigation workflow combines the GPU-trained Isolation Forest with source-computer history for eligible LANL accounts. On a later labeled day the combined detector surfaced 18 of 18 known source windows. The history rule generated 17,484 alerts across 1,468,627 windows. See the [evaluation and security notes](submission/Operations.md) and [demo guide](submission/Demo.md).

Create a case, upload Windows authentication events, review its UTC timeline and Isolation Forest scores, then export a PDF. Cases and original evidence persist in local-data/cases.sqlite. This application is designed for local, single-user investigations.

## Run locally on Windows

From the repository root, use a fresh Python 3.13 environment.

```powershell
py -3.13 -m venv .evidra-env
.\.evidra-env\Scripts\python.exe -m pip install -r requirements.txt
.\.evidra-env\Scripts\python.exe -m uvicorn backend.app.main:app
```

Open http://127.0.0.1:8000. Create an investigation and upload samples/auth-demo.csv. Search for 4625, inspect the flagged source and subsequent successful login, and download the PDF. One timestamp was intentionally omitted to demonstrate review handling. The legacy dashboard under /overview contains simulated data.

## Evidence and training

Upload a UTF-8 CSV with timestamp, event_id, username, source_ip and computer. Use ISO 8601 timestamps with offsets. Missing or invalid times remain visible for review. Events 4624 and 4625 contribute to five-minute counts grouped by source IP within each file. NAT and address changes can affect the grouping. Each upload has a 10 MiB limit.

For a public-data demonstration, upload samples/lanl-auth.csv in a separate investigation. It contains the first 500 headerless LANL rows. LANL +time denotes seconds since collection began. To retrain on an NVIDIA GPU with CUDA Toolkit 13, install cupy-cuda13x in the training environment. Download auth.txt.gz from [Los Alamos National Laboratory](https://csr.lanl.gov/data/cyber1/). The packaged model uses the first six hours of LANL authentication logs. LANL identifies source computers. The Windows CSV adapter uses the source IP as an approximation. Scores measure unusual behavior. They do not establish compromise.

```powershell
.\.evidra-env\Scripts\python.exe -m AI_Model.training.train_auth "$HOME/Downloads/auth.txt.gz"
.\.evidra-env\Scripts\python.exe -m pip install -r tests/requirements.txt
.\.evidra-env\Scripts\python.exe tests/verify_investigation.py
```

Four training hours, one validation hour and one held-out hour produced 101,894, 24,560 and 25,051 source windows respectively. The model flagged 251 held-out windows at the validation score's 99th percentile. A five-failure rule flagged 37. The public slice lacks reviewed labels, so these counts measure alert workload. The controlled demo contains one routine window and one simulated burst.

