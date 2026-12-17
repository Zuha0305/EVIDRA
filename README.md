# ForensiX · NTFS file-system investigations

Run `.\start.ps1` from PowerShell and open http://127.0.0.1:8000. Create a case, upload [the demonstration CSV](samples/ntfs_file.csv), and open **Flagged only** in the NTFS explorer. Select a path to see the recorded time, original CSV fields, anomaly score and evidence digest. Choose **Replay timeline** to follow file activity. Add your own observations before downloading the case PDF.

The application accepts UTF-8 FILE extracts of up to 10 MiB and 100,000 rows. Preserve the header when creating an extract. The large original training CSVs are processed offline. Disk images now feed the same NTFS model through file observations extracted from the master file table. Inventory and Security.evtx results remain separate.

See the [dataset inspection, methodology and evaluation](AI_Model/README.md), [training and testing graph](backend/app/static/ntfs-results.png) and [saved results](AI_Model/models/ntfs_isolation.json). The packaged model works without downloading training data. Use only trusted local model files.

The main web application uses FastAPI, Jinja and the local SQLite case database. Keep it on loopback for one trusted investigator. A flag is a review priority, never a finding of malicious intent.

## Analyze an E01 or DD image

Open a case and select one DD file or all parts of one E01 set in **Upload NTFS evidence**. Up to 512 MiB per multipart request is supported. The browser sends a copy, retained under a unique folder in `image-uploads` beside the case database. Keep adequate free space for multipart spooling, the copy and the derived evidence.

For larger images use **Disk images**. Keep all segments in Downloads, or set `FORENSIX_IMAGE_DIR` before launching the server. Select the DD or first E01 part and choose **Examine and score**. Do not rename, remove or edit any segments while processing. If a local set is missing a part, supply the matching originals and resume. Start a new examination for previously completed inventory-only jobs.

The image page shows segment hashes, job status, partition offsets, the number of observations and flags. Return to the case for flagged records, replay and the PDF. Individual observations link back to the volume and MFT record. CSVs named **Derived MFT** contain extracted metadata. Their hashes are distinct from the image segment hashes.

ForensiX reads accessible NTFS volumes without mounting the disk. It groups equal timestamps from each named file record’s $STANDARD_INFORMATION into MACB observations. It uses the first resolved path and unnamed data-stream size where available. Directory records, extension records and unreadable entries do not receive scores. An unallocated record may have a stale path. Timestamps are metadata, not proof of an action or its author. This does not reconstruct all historical operations, extract file contents, unlock BitLocker or parse the full USN journal. The model was trained on Mendeley FILE timelines. Its detection accuracy on raw disk-image observations is unknown.

The app checkpoints scoring in batches of 2,048 MFT slots. Interrupted jobs can show partial results. Check the final state before interpreting results. The independent 10,000-entry directory preview does not cap MFT scoring.

To reproduce the image integration test, obtain [Fox-IT’s Dissect NTFS test fixture](https://github.com/fox-it/dissect.ntfs/blob/main/tests/_data/ntfs.bin.gz) as a binary file. After installing the test dependencies, run `python -m tests.verify_mft path/to/ntfs.bin.gz` from the repository root. The test verifies the fixture digest, constructs a partitioned DD and both single- and two-segment E01 images, and compares HTTP results against direct metadata scoring. No personal disk image is included in the package.

## Run locally on Windows

The launcher reuses an existing .evidra-env environment. New installations use .forensix-env. Existing EVIDRA_DB, EVIDRA_IMAGE_DIR and EVIDRA_MEMORY_DIR settings remain valid when their FORENSIX equivalents are unset.

From the repository root, use a fresh Python 3.13 environment.

```powershell
py -3.13 -m venv .forensix-env
.\.forensix-env\Scripts\python.exe -m pip install -r requirements.txt
.\.forensix-env\Scripts\python.exe -m uvicorn backend.app.main:app
```

## Legacy authentication workflow

For the separate authentication regression example, create an investigation and upload samples/auth-demo.csv. Search for 4625, inspect the flagged source and subsequent successful login, and download the PDF. One timestamp was intentionally omitted to demonstrate review handling.

### Authentication evidence and training

Upload a UTF-8 CSV with timestamp, event_id, username, source_ip and computer. Use ISO 8601 timestamps with offsets. Missing or invalid times remain visible for review. Events 4624 and 4625 contribute to five-minute counts grouped by source IP within each file. NAT and address changes can affect the grouping. Each upload has a 10 MiB limit.

For a public-data demonstration, upload samples/lanl-auth.csv in a separate investigation. It contains the first 500 headerless LANL rows. LANL +time denotes seconds since collection began. To retrain on an NVIDIA GPU with CUDA Toolkit 13, install cupy-cuda13x in the training environment. Download auth.txt.gz from [Los Alamos National Laboratory](https://csr.lanl.gov/data/cyber1/). The packaged model uses the first six hours of LANL authentication logs. LANL identifies source computers. The Windows CSV adapter uses the source IP as an approximation. Scores measure unusual behavior. They do not establish compromise.

```powershell
.\.forensix-env\Scripts\python.exe -m AI_Model.training.train_auth "$HOME/Downloads/auth.txt.gz"
.\.forensix-env\Scripts\python.exe -m pip install -r tests/requirements.txt
.\.forensix-env\Scripts\python.exe tests/verify_investigation.py
```

Four training hours, one validation hour and one held-out hour produced 101,894, 24,560 and 25,051 source windows respectively. The model flagged 251 held-out windows at the validation score's 99th percentile. A five-failure rule flagged 37. The public slice lacks reviewed labels, so these counts measure alert workload. The controlled demo contains one routine window and one simulated burst.


## Windows memory analysis

Open a case and choose Memory. Place a Windows RAM capture in Downloads or set FORENSIX_MEMORY_DIR before starting the server. Choose windows.info first, then windows.pslist or windows.netscan. A DD disk image is not a RAM capture. Offline analysis requires matching cached symbols. Optional online lookup allows Volatility to fetch missing symbols. See https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html

Use a single worker. Runs have a 15 minute plugin timeout and 16 MiB JSON result limit. Successful results are stored in the case database and can be exported as JSON. Protect this database and exports as sensitive evidence. SHA-256 covers the selected file only. Memory results are separate from the NTFS model and PDF. Run python -m tests.verify_layout_memory with Chrome and the test dependencies installed for responsive layout, CLI and negative capture tests.
