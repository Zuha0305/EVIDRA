# Investigation demonstration

1. Open the app, create an investigation and upload `samples/auth-demo.csv`. Compare the SHA-256 in Evidence with PowerShell's `Get-FileHash samples/auth-demo.csv`.
2. Search for 4625. Clear the search and show the subsequent successful logon. Identify the missing timestamp marked for review.
3. Compare the two source windows. The repeated failures produced an alert. Open the analyst notes, record the sample source and save.
4. Export the PDF and show the case title, hash, flagged window, notes and score distribution.
5. Open a second investigation for `samples/lanl-auth.csv`. Explain that the times are seconds since collection began.

## Results to explain in the viva

The RTX 4050 trained the Isolation Forest using four hours of LANL data. The next hour calibrated its threshold and the following hour measured alert volume. A later evaluation matched 25 documented red-team events to 19 source windows between hours 6 and 72. Both the model and the five-failure rule missed all 19.

In eight controlled scenarios the model caught three of four suspicious cases and flagged two of four benign cases. The five-failure rule caught three with zero false alerts. Discuss the missed quiet logon and the benign inventory burst. An unusual score warrants review.

## Reproduce the evaluation

Run commands from the repository root in the documented Python environment.

```powershell
python -m tests.evaluate_scenarios
python -m AI_Model.training.evaluate_auth "$HOME/Downloads/auth.txt.gz" "$HOME/Downloads/redteam.txt.gz"
```

The label file is from the LANL 2015 collection, distributed here via the [LANL dataset mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/main/lanl-2015). The evaluator matches timestamp, source user and both computers, then scores all eligible logons in the same source window with the saved threshold.
