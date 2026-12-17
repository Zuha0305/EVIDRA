"""Rebuild the project report, evaluation plot and portable source submission."""
from pathlib import Path
import json
import textwrap
import zipfile

from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure
from matplotlib.image import imread

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "submission"
metrics = json.loads((ROOT / "AI_Model/models/auth_isolation.json").read_text())
validation = json.loads((OUT / "validation.json").read_text())
plot = Figure(figsize=(7, 4), layout="constrained")
ax = plot.subplots()
bars = ax.bar(["GPU Isolation Forest", "Five-failure rule"], [metrics["test_alerts"], metrics["baseline_test_alerts"]])
ax.bar_label(bars)
ax.set(ylabel="Flagged source windows", title=f"Held-out alert volume across {metrics['windows'][2]:,} windows")
plot.savefig(OUT / "evaluation.png")
chapters = [
    ("Introduction", "ForensiX preserves uploaded authentication evidence and helps an investigator identify unusual source activity. The input is previously collected data."),
    ("Literature review", "Liu, Ting and Zhou introduced Isolation Forest in 2008 (doi.org/10.1109/ICDM.2008.17). Short expected random partition paths indicate unusual observations. LANL documents the public event schema at csr.lanl.gov/data/cyber1/."),
    ("Methodology", "Preserve original bytes in SQLite and record SHA-256. Parse the CSV, retain raw times, normalize offset timestamps and order events. LANL timestamps remain collection-relative. Aggregate logons by source and five-minute window."),
    ("Dataset", f"The first six hours comprise {metrics['raw_rows']:,} LANL events. Four hours train the forest, one calibrates the threshold and one tests alert volume. A separate controlled Windows CSV includes routine activity, a failure burst followed by success, and a missing timestamp."),
    ("AI implementation", "Fit 100 random isolation trees on an NVIDIA RTX 4050 with CuPy and CUDA. Each tree samples 1,024 training windows. Inputs are logon count, failures, failure fraction, distinct users and destinations. NumPy evaluates tree paths on ordinary deployment hardware."),
    ("GUI integration", "The FastAPI workspace creates persistent investigations, accepts uploads, displays searchable events and ranked five-minute windows, saves notes and exports a case PDF. Original files are rehashed when reporting."),
    ("Results", f"The GPU model flagged {metrics['test_alerts']} held-out windows and the threshold rule flagged {metrics['baseline_test_alerts']}. On the controlled CSV the burst was flagged and the routine source was below threshold. HTTP checks cover invalid input, hash equality, PDF output and stored bytes."),
    ("Conclusion", "This prototype supports local review. Six hours of activity cover limited operating conditions. Public records without analyst labels cannot establish detection precision or recall. Source IP is an approximation for host identity and separate uploads are scored independently.")
]
with PdfPages(OUT / "Project-report.pdf") as pdf:
    for start in (0, 4):
        fig = Figure(figsize=(8.27, 11.69))
        fig.text(.08, .94, "ForensiX authentication investigations", size=18)
        for index, (title, body) in enumerate(chapters[start:start+4]):
            y = .85 - index * .20
            fig.text(.08, y, title, size=14)
            fig.text(.08, y-.035, textwrap.fill(body, 84), va="top", size=10)
        pdf.savefig(fig)
    pdf.savefig(plot)
    fig = Figure(figsize=(8.27, 11.69))
    fig.text(.08, .93, "Detection validation", size=18)
    matched = validation["matched_windows"]
    detected = validation["detected_windows"]
    findings = [
        f"Between LANL hours 6 and 72, {validation['matched_events']} documented red-team events matched the original authentication records across {matched} source windows. The frozen model detected {detected}/{matched}. The five-failure rule detected {validation['baseline_detected_windows']}/{matched}. Other LANL windows have unknown labels.",
        "Eight separately constructed Windows scenarios covered four benign and four suspicious cases. The model detected three suspicious cases and flagged two benign cases. It missed the quiet unauthorized logon. Routine inventory and shared-gateway traffic produced false alerts. The baseline detected three suspicious cases with zero false alerts.",
        "The model supports triage of unusual volumes and failure patterns. Low-volume unauthorized logons can look routine. An investigator should correlate events with account ownership and host context. This evaluation covers a limited time interval and a small controlled set."
    ]
    for i, paragraph in enumerate(findings):
        fig.text(.08, .84 - i*.19, textwrap.fill(paragraph, 82), va="top", size=11)
    pdf.savefig(fig)
    context = json.loads((OUT / "context-validation.json").read_text())
    capacity = json.loads((OUT / "capacity.json").read_text())
    fig = Figure(figsize=(8.27, 11.69))
    fig.text(.08, .93, "Account history and service validation", size=18)
    findings = [
        f"On LANL hours 120 to 144, the original detector surfaced {context['original_hits']} of {context['matched_windows']} documented source windows. Combining first-day account history with the model surfaced {context['combined_hits']}.",
        f"The new rule flagged {context['context_alert_windows']:,} of {context['eligible_windows']:,} eligible source windows. Most windows have unknown labels. Unfamiliar devices require analyst review.",
        f"The workstation passed {capacity['normal_successes']} ordinary concurrent reads and recovered after a {capacity['requests']}-request burst. Browser layout checks passed at widths {capacity['viewport_widths']}.",
        "Case changes have a locally verifiable audit trail. The application enforces request quotas, bounds input sizes and rejects cross-site writes. Operating scope is a trusted single-user workstation."
    ]
    for i, paragraph in enumerate(findings):
        fig.text(.08, .84-i*.16, textwrap.fill(paragraph, 82), va="top", size=11)
    pdf.savefig(fig)
    fig = Figure(figsize=(8.27, 9))
    fig.subplots().imshow(imread(ROOT / "samples/investigation.png"))
    fig.axes[0].axis("off")
    pdf.savefig(fig)
with zipfile.ZipFile(OUT / "ForensiX.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    for pattern in ("README.md","requirements.txt","start.ps1","backend/app/**/*","AI_Model/training/*.py",
                    "AI_Model/models/*","samples/*","tests/*.py","tests/requirements.txt","submission/*.pdf","submission/*.png","submission/*.json","submission/*.md",
                    "submission/build.py","frontend/src/**/*","frontend/public/**/*","frontend/*.json",
                    "frontend/*.ts","frontend/index.html"):
        for path in ROOT.glob(pattern):
            if path.is_file() and "__pycache__" not in path.parts:
                archive.write(path, path.relative_to(ROOT))

