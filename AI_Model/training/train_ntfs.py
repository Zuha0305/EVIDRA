"""Reproduce the NTFS study from Mendeley 8dfh724hvc version 1."""
import csv
import hashlib
import io
import json
import random
import time
import zipfile
import zlib
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from backend.app.ntfs_features import FEATURES, MODEL, ROOT, features, parse_record, validate

BASE = ROOT / "local-data/datasets/mendeley"
SOURCES = [
    ("Stolen_Szechuan_Sauce_DC_file",951089470,843863),
    ("NIST_Data_Leakage_Case_file",4102416929,1907945),
    ("Magnet_CTF_2019_Windows_Desktop_file",826343322,1862397),
]


def stream(name):
    """Read a local extracted CSV or a raw DEFLATE member from the official ZIP."""
    plain = BASE / (name+".csv")
    if plain.exists():
        with plain.open("rb") as f:
            yield from f
        return
    packed = BASE / (name+".deflate")
    if not packed.exists():
        with zipfile.ZipFile(BASE/"8dfh724hvc.zip") as z:
            member = next(m for m in z.namelist() if m.endswith("/"+name+".csv"))
            with z.open(member) as f:
                yield from f
        return
    d = zlib.decompressobj(-15)
    pending = b""
    with packed.open("rb") as f:
        while chunk := f.read(131072):
            parts = (pending+d.decompress(chunk)).split(b"\n")
            pending = parts.pop()
            for part in parts: yield part+b"\n"
    if pending: yield pending
    if not d.eof: raise ValueError("Incomplete download")


def sample(info, excluded):
    name, expected_crc, expected_count = info
    start=time.perf_counter()
    crc = 0
    digest=hashlib.sha256()
    def lines():
        nonlocal crc
        for line in stream(name):
            crc=zlib.crc32(line,crc)
            digest.update(line)
            yield line.decode("utf-8")
    it=csv.reader(lines(),strict=True)
    header=next(it)
    validate(header)
    rng=random.Random(42)
    chosen=[]
    total=0
    for total,row in enumerate(it,1):
        if len(row)!=len(header): raise ValueError(f"{name} width at {total}")
        if len(chosen)<30000:
            chosen.append((total,row))
        else:
            n=rng.randrange(total)
            if n<len(chosen): chosen[n]=(total,row)
    if crc!=expected_crc or total!=expected_count:
        raise ValueError(f"{name} CRC or count mismatch {crc}, {total}")
    matrix, originals=[],[]
    for line, values in sorted(chosen):
        record=parse_record(dict(zip(header,values)),line)
        if record is None: continue
        key=tuple(record[k] for k in ("path","stamp","macb","size","source","allocation"))
        if key in excluded: continue
        excluded.add(key)
        matrix.append(features(record))
        originals.append(values)
    print(name,total,len(matrix),flush=True)
    return np.array(matrix),dict(source=name,sha256=digest.hexdigest(),rows=total,
        sampled=len(chosen),used=len(matrix),read_seconds=time.perf_counter()-start),header,originals


def main():
    seen=set()
    sets=[sample(info,seen) for info in SOURCES]
    X,valid,test=[s[0] for s in sets]
    metrics=[s[1] for s in sets]
    model=make_pipeline(SimpleImputer(strategy="median",keep_empty_features=True,add_indicator=True),
        IsolationForest(n_estimators=150,max_samples=512,random_state=42,n_jobs=2))
    t=time.perf_counter()
    model.fit(X)
    fit=time.perf_counter()-t
    threshold=float(np.quantile(-model.score_samples(valid),.98))
    for (data,m,_,_) in sets:
        durations=[]
        for _ in range(3):
            t=time.perf_counter()
            scores=-model.score_samples(data)
            durations.append(time.perf_counter()-t)
        m.update(seconds=float(np.median(durations)),flags=int((scores>=threshold).sum()))
    limits=np.quantile(model[0].transform(X)[:,:len(FEATURES)],[.01,.99],axis=0).T
    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump(dict(features=FEATURES,pipeline=model,threshold=threshold,limits=limits),MODEL,compress=3)
    results=dict(sets=metrics,threshold=threshold,fit_seconds=fit,
        model_sha256=hashlib.sha256(MODEL.read_bytes()).hexdigest())
    MODEL.with_suffix(".json").write_text(json.dumps(results,indent=2))
    # Real rows from the held-out source, in original order, for a bounded web demo.
    with (ROOT/"samples/ntfs_file.csv").open("w",encoding="utf8",newline="") as f:
        w=csv.writer(f)
        w.writerow(sets[2][2])
        w.writerows(sets[2][3][i] for i in sorted(random.Random(42).sample(range(len(test)),1500)))
    plot(results)


def plot(result):
    data=result["sets"]
    plt.style.use("dark_background")
    fig,axes=plt.subplots(1,3,figsize=(13,4.9),facecolor="#161227")
    fig.subplots_adjust(left=.045,right=.975,top=.76,bottom=.24,wspace=.23)
    fig.text(.045,.885,"NTFS   /   Isolation Forest benchmark",fontsize=19,weight="bold")
    for ax,label,values,fmt in zip(axes,["Records scored","Review rate (%)","Records / second"],
        [[m["used"] for m in data],[100*m["flags"]/m["used"] for m in data],
         [m["used"]/m["seconds"] for m in data]],[",d",".2f",",.0f"]):
        ax.set_facecolor("#231c38")
        bars=ax.bar(["Train","Calibrate","Test"],values,color=["#c999ff","#ffca89","#65e1dd"],width=.58)
        ax.bar_label(bars,labels=[format(v,fmt) for v in values],padding=4)
        ax.set_ylim(0,max(values)*1.22)
        ax.set_title(label,pad=10,loc="left")
        ax.spines[:].set_visible(False)
        ax.tick_params(axis="y",left=False,labelleft=False)
    fig.text(.045,.115,f"Fit time {result['fit_seconds']:.2f} s   /   150 trees   /   Median of three scoring passes, excluding CSV parsing")
    fig.text(.045,.05,"Train on Stolen Szechuan DC   •   Calibrate on NIST Data Leakage   •   Test on Magnet CTF 2019   •   No maliciousness labels")
    fig.savefig(ROOT/"backend/app/static/ntfs-results.png",dpi=145)
    plt.close(fig)


if __name__=="__main__":
    main()
