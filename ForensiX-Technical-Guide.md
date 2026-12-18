# ForensiX | Technical guide and demo notes

## What happens during a demo

PowerShell starts Uvicorn on 127.0.0.1:8000. FastAPI redirects / to /investigations. The investigator creates a case and submits a file. The application stores case evidence in SQLite, computes a SHA-256 digest, parses supported observations and scores them using saved model parameters. It keeps the original fields available for inspection. The analyst reviews flags, checks timestamps and records findings in a PDF. Uploading evidence does not retrain the model.

For the Desktop file ForensiX-MagnetCTF2019-Browser-Review.csv, show all 90 observations first. The six flags are observations of the NTFS change journal ($Extend/$UsnJrnl:$J) from March 17. Then clear the filter to show the March 18 Edge and Chrome cache entries, including an Outlook Web Access stylesheet. A cached stylesheet alone cannot establish who accessed an account or whether data left the computer. The selection comes from the held-out exercise and includes a period selected for its flags. Do not use it to estimate performance.

## 1. The model that scores NTFS evidence

The project trains scikit-learn IsolationForest locally with AI_Model/training/train_ntfs.py. The algorithm comes from scikit-learn. The fitted trees and preprocessing come from this project's training pipeline. The saved file is AI_Model/models/ntfs_isolation.joblib. Its SHA-256 matched the training JSON during this review.

The source is [Marková, Sokol, Krišáková and Kováčová, Dataset of Windows operating system forensics artefacts, Mendeley Data v1](https://doi.org/10.17632/8dfh724hvc.1), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The [paper](https://pmc.ncbi.nlm.nih.gov/articles/PMC11263938/) describes preprocessing. The FILE tables contain 45 columns including an index. One observation can describe multiple timestamp types. A file may appear many times.

| Separate case | Purpose | Original rows | Sampled | Used | Flagged | Review rate |
|---|---|---:|---:|---:|---:|---:|
| Stolen Szechuan Sauce DC | Fit trees and imputer | 843,863 | 30,000 | 16,241 | 147 | 0.91% |
| NIST Data Leakage Case | Choose cutoff | 1,907,945 | 30,000 | 11,295 | 308 | 2.73% |
| Magnet CTF 2019 Windows Desktop | Held-out test | 1,862,397 | 30,000 | 18,709 | 2,553 | 13.65% |

The split is by case. This tests transfer to another investigation. The archive inventory also lists Magnet 2020 and 2022, which were inspected only. A likely duplicate Desktop table was excluded. The three selected sources give 90,000 sampled observations and 46,245 retained observations.

1. Stream each source with reservoir sampling, seed 42. Verify expected CRC and counts. Keep supported file-stat, MFT and USN journal rows. Exclude shell-only rows.
2. Deduplicate by path, normalized time, MACB combination, size, source and allocation across splits, giving earlier splits priority. This may collapse distinct journal events. Live inference keeps eligible duplicates.
3. Construct 14 numeric features as shown below. Normalize offset-aware times to UTC. Keep naive times on their source clock. Missing dates and the 1970-01-01 placeholder stay out of replay.
4. Fit SimpleImputer on training data with median replacement, keep_empty_features=True and add_indicator=True. Missing indicators can increase the final input width.
5. Fit 150 trees with max_samples=512, random_state=42 and n_jobs=2. Each tree repeatedly chooses a feature and a random split. Observations isolated in fewer steps tend to be more unusual.
6. Use the negative of score_samples. Flag scores at or above 0.6435982570835268, the calibration set's 98th percentile. Ties explain why more than 2% can be flagged. The score is not a probability. Feature notes compare values with training percentiles 1 and 99.
7. The saved fit took about 0.21 seconds. Scoring 18,709 test rows took about 0.071 seconds excluding parsing and storage. These timings come from the saved run.

| Inputs | Calculation |
|---|---|
| 1–4 | ln(1 + bytes), path separator count, filename length, extension length |
| 5 | Extension in exe, bat, cmd, com, ps1, vbs, msi, dll, scr |
| 6 | Extension in doc, docx, pdf, xls, xlsx, ppt, pptx, txt |
| 7 | Unallocated indicator, missing when unknown |
| 8–11 | M content modified, A accessed, C metadata changed, B created |
| 12–13 | Sine and cosine of 2π × (hour + minute/60) / 24, keeping midnight close to 23:59 |
| 14 | Saturday or Sunday |

Raw path text, hashes, case IDs, inode and year are excluded from model inputs. The hash supports integrity checking. It cannot identify an attacker. Unallocated status alone cannot establish intentional deletion.

**What accuracy can we claim?** No verified malicious/benign labels exist for this NTFS experiment. The 13.65% is the proportion selected for review. Accuracy, precision, recall and F1 cannot be established from these counts. Differences between cases can also cause flags. The packaged 1,500-row sample has 190 flags and comes from the same test set. Disk-image MFT observations use the same model and have no separate validated accuracy.

## 2. Authentication analysis

[Los Alamos National Laboratory authentication data](https://csr.lanl.gov/data/cyber1/) supplies auth.txt.gz and redteam.txt.gz. The saved six-hour experiment processed 2,132,973 raw records. It retains valid LogOn outcomes and groups by source computer in five-minute windows. The Windows CSV adapter uses source IP for events 4624 and 4625, which can group multiple computers behind one address.

| Hours from start | Purpose | Windows |
|---|---|---:|
| 0–4 | Training | 101,894 |
| 4–5 | Calibration | 24,560 |
| 5–6 | Testing | 25,051 |

Five inputs measure logon attempts, failures, failure fraction, unique accounts and unique destinations. The project implements its own isolation trees in CUDA via CuPy. The saved run identifies an NVIDIA GeForce RTX 4050 Laptop GPU. Training uses 100 trees, 1,024 sampled windows per tree without replacement and seed 42. Portable arrays support CPU inference. The 99th percentile validation cutoff is 0.7042755734701246. Test alerts totaled 251 versus 37 for a rule requiring at least five failures per source in five minutes.

**Independent label checks matter.** In submission/validation.json, both the forest and baseline hit 0 of 19 known red-team windows in hours 6–72. In submission/context-validation.json, hours 120–144, the original detector hit 0 of 18. Combined with an unfamiliar-source check, detection reached 18 of 18 with 17,484 context alerts among 1,468,627 eligible windows. The check uses first-day history for 6,534 accounts. These different periods cannot support a direct before-and-after accuracy claim. The history applies to LANL identities only.

## 3. Separate classification experiments

- [LogHub HDFS v1](https://zenodo.org/records/8196385) uses Event_occurrence_matrix.csv joined one-to-one with anomaly_label.csv by BlockId. Each block has 29 event counts E1–E29 and a Normal or Anomaly label. Exact split counts are absent from the saved metadata. The local ZIP failed to open, so those counts remain unverified.
- [CICIDS2017, project download mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017) uses eight MachineLearningCVE CSVs, 78 features, BENIGN versus all other labels. The trainer samples up to 50,000 per class in 100,000-row chunks, giving 80,000 training and 20,000 test flows at the full cap. Invalid numeric values and infinities become missing. Balanced samples change the class distribution relative to live traffic.
- Both use a stratified 80/20 random split with seed 42. These are row-level tests. They do not measure transfer to a new incident. Both trainers use median imputation. Logistic Regression uses standard scaling, balanced class weights and max_iter=1000. Random Forest uses 150 trees, balanced weights and n_jobs=-1. Isolation Forest uses 150 trees, standard scaling, n_jobs=-1 and only normal training rows. Contamination is 0.03 for HDFS and 0.10 for CICIDS. All three use random_state=42.
- Logistic Regression learns a weighted decision boundary. Random Forest combines labeled decision trees. Isolation Forest measures how easily a record can be separated. Only Random Forest is selected by POST /api/models/{model_id}/score for hdfs or cicids. The returned confidence field is the probability assigned to class 1, even when the predicted class is normal.

### Saved test results in percent

Accuracy measures the fraction correct. Precision measures how many positive predictions are true positives. Recall measures how many known positives were found. F1 is the harmonic mean of precision and recall. HDFS Isolation Forest illustrates why high accuracy can coexist with poor anomaly detection.

| Dataset | Model | Accuracy | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|
| hdfs | logistic_regression | 99.887 | 96.310 | 99.970 | 98.106 |
| hdfs | random_forest | 99.994 | 99.852 | 99.941 | 99.896 |
| hdfs | isolation_forest | 94.624 | 9.728 | 10.095 | 9.908 |
| cicids | logistic_regression | 94.540 | 94.187 | 94.940 | 94.562 |
| cicids | random_forest | 99.845 | 99.880 | 99.810 | 99.845 |
| cicids | isolation_forest | 68.045 | 82.484 | 45.820 | 58.914 |

## 4. Code map

All paths are relative to the repository. Open these files in order for a walkthrough.

### AI_Model/training/

| File | Responsibility |
|---|---|
| download_ntfs.py | Fetch the three selected FILE tables from Mendeley |
| train_ntfs.py | Sample, filter, deduplicate, fit, calibrate, evaluate and export the demo CSV |
| train_auth.py | Read LANL gzip, split chronological windows, train and export authentication model |
| gpu_forest.py | CuPy CUDA kernel for growing isolation trees |
| evaluate_auth.py | Compare the saved detector with known red-team windows |
| evaluate_context.py | Build first-day account histories and evaluate unfamiliar sources |
| benchmark.py | Compare CPU runs with 25, 50 and 100 trees |
| download.py | Retrieve and verify HDFS and CICIDS files |
| train_hdfs.py | Merge labels and event counts, train three models and plot confusion matrices |
| train_cicids.py | Sample network flows, clean fields, train three models and evaluate |
| charts.py | Generate dashboard charts from measured results |

### backend/app/

| File | Responsibility |
|---|---|
| main.py | FastAPI app, router registration, health check, redirect and API endpoints |
| investigation.py | Case creation, uploads, authentication analysis, SQLite, audit digests, analyst notes and PDF reports |
| ntfs_features.py | validate, parse_record, features, read_csv, artifact and score. Check model digest and input schema before inference |
| ntfs.py | Store NTFS scores, filter records, show details, build timelines and report sections |
| mft_analysis.py | Read Master File Table standard information and derive file observations |
| images.py | Read DD and E01 disk images, inventory partitions and files, parse Security.evtx and manage checkpoints |
| memory.py | Volatility 3 memory analysis including system information, processes and network connections |
| auth_features.py | Group logons by source and five-minute window |
| isolation.py | Score exported authentication trees on CPU |
| profile.py | Compare successful LANL logons with the first-day account history |
| sequence.py | Keep UTC chronology and collection-relative timelines distinct |
| models.py | List HDFS/CICIDS metadata and load Random Forest models for API requests |
| schemas.py | Request and response data structures |
| store.py | In-memory API data, reset on restart. The investigation workspace uses local-data/cases.sqlite by default |
| assistant.py | Deterministic query responses from local data and metadata |
| local_review.py | Optional Qwen review of selected NTFS record summaries |
| security.py | Resource controls for the local server |
| __init__.py | Package marker |

The optional reviewer requests **qwen3:4b** from a local Ollama-compatible service at 127.0.0.1 port 11434. The request uses temperature 0, context 4,096, prediction limit 256 and thinking disabled. It supplies counts and selected record IDs, timestamps, sizes, MACB flags and scores. The response must select an existing ID and one allowed check. Qwen is an external pretrained model. No Qwen training script is present. Its installation and exact weight origin were not verified. It does not compute the anomaly scores.

### User interface, storage and testing

- start.ps1 starts the local server, checks /health and supports -Check. requirements.txt defines the Python environment. The active website uses backend/app/templates/ for Jinja HTML and backend/app/static/ for CSS, charts and JavaScript. Start with forensic_base.html, investigation.html, ntfs_panel.html, ntfs_record.html and ntfs_timeline.html. See workspace.js, ntfs-review.js, replay.js and memory.js for browser behavior.
- frontend/src/main.tsx mounts the separate React interface. App.tsx contains the UI and api.ts handles API requests. frontend/package.json lists React, React DOM, TypeScript, Vite and Oxlint. start.ps1 launches Uvicorn alone.
- AI_Model/models/ contains two .joblib files for NTFS and authentication and six local .pkl files named by dataset and algorithm. The .pkl files are absent from the Git tracked-file list. A fresh checkout may lack them. JSON files store metrics, thresholds, feature lists or account history. AI_Model/ntfs_inventory.json describes the inspected archive.
- tests/verify_ntfs.py and verify_investigation.py exercise HTTP workflows. verify_images.py checks DD/E01 fixtures, verify_mft.py checks MFT extraction, verify_layout_memory.py covers layout and memory, verify_capacity.py exercises bounded traffic and evaluate_scenarios.py scores controlled authentication examples. These tests serve a different purpose from held-out ML evaluation.
- submission/validation.json, context-validation.json, benchmark.json, scenarios.json and capacity.json contain saved measurements. submission/build.py and package_ntfs.py are submission utilities.

## 5. Libraries and tools

The versions below are declared requirements. They are not a snapshot of every installed package.

| Library | Use |
|---|---|
| pandas, NumPy | Tables, joins, numeric arrays, sampling and score percentiles |
| scikit-learn | Imputation, scaling, pipelines, splitting, model fitting and metrics |
| joblib | Serialize and reload fitted models |
| Matplotlib | Training plots and confusion matrices |
| seaborn, Plotly | Declared visualization dependencies |
| FastAPI, Uvicorn | HTTP routes and local ASGI server |
| Jinja2, python-multipart | Render templates and accept form uploads |
| dissect.target, dissect.fat, dissect.eventlog | File systems, FAT support and Windows event logs. Image code also imports dissect.volume and dissect.evidence |
| volatility3 | Analyze Windows memory images |
| CuPy and CUDA | Optional GPU training for authentication. README specifies cupy-cuda13x for CUDA 13 |
| sqlite3, hashlib, csv, json, gzip, zipfile, datetime, pathlib | Python standard library for persistence, hashing, parsing, archives, times and paths |
| pypdf, Playwright, pyfatfs, setuptools | Test PDF reading, browser automation, FAT fixtures and packaging support |

### Python requirements

~~~text
pandas>=2.2,<3.0
numpy>=2.1,<3.0
scikit-learn==1.6.1
matplotlib>=3.10,<4.0
seaborn>=0.13,<1.0
plotly>=5.24,<7.0
joblib>=1.4,<2.0
fastapi>=0.115,<1.0
uvicorn[standard]>=0.34,<1.0
jinja2>=3.1,<4.0
python-multipart>=0.0.20,<1.0
dissect.target==3.25.1
dissect.eventlog==3.11
dissect.fat==3.13
volatility3==2.28.2

Test dependencies
pypdf>=5,<8
playwright>=1.55,<2
pyfatfs==1.1.0
setuptools<81
~~~

## 6. Reproducibility and limitations

The saved measurements above were read from project artifacts. No retraining was performed for this guide. The local CICIDS folder has only one complete CSV of eight required, and the local HDFS ZIP is incomplete. The authentication trainer references an undefined variable named matrices when writing metadata after saving the model. That statement would need to use (training, validation, test) before reproducing the run. Keep saved artifacts intact during the demo. Consult AI_Model/README.md for NTFS reproduction commands.

### CICIDS input columns in model order
Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, Total Length of Fwd Packets, Total Length of Bwd Packets, Fwd Packet Length Max, Fwd Packet Length Min, Fwd Packet Length Mean, Fwd Packet Length Std, Bwd Packet Length Max, Bwd Packet Length Min, Bwd Packet Length Mean, Bwd Packet Length Std, Flow Bytes/s, Flow Packets/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min, Fwd IAT Total, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min, Bwd IAT Total, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min, Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Length, Bwd Header Length, Fwd Packets/s, Bwd Packets/s, Min Packet Length, Max Packet Length, Packet Length Mean, Packet Length Std, Packet Length Variance, FIN Flag Count, SYN Flag Count, RST Flag Count, PSH Flag Count, ACK Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, Down/Up Ratio, Average Packet Size, Avg Fwd Segment Size, Avg Bwd Segment Size, Fwd Header Length.1, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate, Subflow Fwd Packets, Subflow Fwd Bytes, Subflow Bwd Packets, Subflow Bwd Bytes, Init_Win_bytes_forward, Init_Win_bytes_backward, act_data_pkt_fwd, min_seg_size_forward, Active Mean, Active Std, Active Max, Active Min, Idle Mean, Idle Std, Idle Max, Idle Min
