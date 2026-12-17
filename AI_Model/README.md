# ForensiX · NTFS Isolation Forest

## Data and licensing

Eva Marková, Pavol Sokol, Sophia Petra Krišáková and Kristína Kováčová (2024), [Dataset of Windows operating system forensics artefacts, version 1](https://doi.org/10.17632/8dfh724hvc.1), Mendeley Data. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The authors describe preprocessing and date replacements in their [Data in Brief paper](https://pmc.ncbi.nlm.nih.gov/articles/PMC11263938/). The sample CSV is a filtered, resampled and reserialized subset of the Magnet CTF 2019 FILE table. The source values and header are retained. The training code derives numerical features from the records.

The archive contains six FILE entries and six event-log entries. The Desktop entry has the DC filename, size and CRC, so it was excluded as a likely duplicate. The published paper reports a different Desktop count. Event logs are outside this experiment.

## Reproduce on Windows

From the project root with the dependencies in requirements.txt installed, run the following commands.

```powershell
.\.evidra-env\Scripts\python.exe -m AI_Model.training.download_ntfs
.\.evidra-env\Scripts\python.exe -m AI_Model.training.train_ntfs
.\.evidra-env\Scripts\python.exe -m pip install -r tests/requirements.txt
.\.evidra-env\Scripts\python.exe -m unittest tests.verify_ntfs tests.verify_investigation
```

The downloader reads only the three selected FILE members from the published ZIP. If the archive layout changes or range downloads fail, download version 1 from the DOI page and save the original ZIP at `local-data/datasets/mendeley/8dfh724hvc.zip` in a clean data directory. The trainer also accepts original extracted CSVs at that location. It checks each selected CSV against its original ZIP CRC and record count. It saves SHA-256 values in `models/ntfs_isolation.json`. Restart the local server after retraining. Existing case scores retain their original threshold and model digest.

## Inspection and experimental design

The [archive inspection](ntfs_inventory.json) counted 21,939,167 records in five distinct FILE tables. Magnet CTF 2020 (6,655,042) and Magnet CTF 2022 (10,669,920) were inspected only. The three tables below contributed to the experiment. All five have 45 columns including an unnamed index. One row represents one timeline observation and may carry several MACB flags. It does not necessarily identify a unique file. There is no verified malicious/benign target.

| Role | FILE table | Source rows | Sampled | Used | Flagged | Review rate |
|---|---|---:|---:|---:|---:|---:|
| Fit | Stolen_Szechuan_Sauce_DC | 843,863 | 30,000 | 16,241 | 147 | 0.91% |
| Threshold | NIST_Data_Leakage_Case | 1,907,945 | 30,000 | 11,295 | 308 | 2.73% |
| Held-out evaluation | Magnet_CTF_2019_Windows_Desktop | 1,862,397 | 30,000 | 18,709 | 2,553 | 13.65% |

Each UTF-8 source is streamed once. Seeded reservoir sampling limits memory. After sampling, unsupported source rows are excluded. The trainer retains one observation per path, normalized timestamp, MACB combination, size, source and allocation state, with training taking precedence over later splits. This removes repeated metadata patterns and can collapse distinct records sharing a journal path. Inference preserves every eligible row. The published review rates describe the deduplicated samples, not the original populations.

The application reads the original filename, datetime, M, A, C and B fields. Source indicators identify MFT, USN and NTFS file-stat records. Shell-only observations are excluded. The original filename may be the journal or MFT itself. Check the inode and original fields before attributing activity. The parser uses the recorded allocation fields, with the explicit is_allocated value in extra as a fallback. Unallocated status cannot establish when or why a deletion occurred.

The 14 numeric inputs are log-transformed size, path depth, name length, extension length, executable/library and document indicators, unallocated status, four MACB flags, sine and cosine of hour, and weekend status. M denotes content modification, A access, C metadata change and B creation. No case ID, hash, inode, raw path string, year or row index enters the model. A single timestamp cannot support reliable per-file time differences. The pipeline preserves missing times and the authors’ 1970-01-01 placeholder outside the replay. Timezone-aware timestamps are normalized to UTC. Naive values retain the source clock.

A training-only median imputer with missing indicators precedes a 150-tree scikit-learn Isolation Forest, with 512 observations per tree and seed 42. The model and imputer are serialized together. Higher negative score_samples values mean more unusual observations. The cutoff of 0.643598257 is the 98th percentile on the independent calibration case, with equality included. Tied scores can raise the flagged proportion above 2%. Feature notes show observed values and training percentile comparisons. They do not explain every tree decision.

The elevated held-out review rate suggests sensitivity to differences among cases. It does not measure attack prevalence. The data cannot establish precision, recall or accuracy. The [chart](../backend/app/static/ntfs-results.png) uses median scoring time across three passes, excluding parsing, storage and rendering. Fit and scoring times vary by machine and load.

## Demonstration and testing

The [demo](../samples/ntfs_file.csv) contains 1,500 rows selected independently of model scores from the held-out sample. The packaged pipeline flags 190 of them. The example exercises the workflow and is part of the held-out evaluation, not a fourth independent test. The PDF includes the top 50 flagged rows, source digests, model limitations and separate analyst notes. All scored rows remain available in the case.

The HTTP test starts a temporary server and database, checks malformed inputs, compares all stored predictions with direct inference, checks case isolation, downloads original bytes and reads the PDF. The legacy authentication workflow remains available separately.
