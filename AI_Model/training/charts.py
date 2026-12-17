"""Generate the dashboard charts from measured runs, with no evidence records."""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "backend/app/static"
read = lambda name: json.loads((ROOT/name).read_text(encoding="utf-8-sig"))
b = read("submission/benchmark.json")
runs = b["runs"]
aqua, pink, gold = "#60e2de","#ce9bff","#ffcc84"
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":10,"text.color":"#e9e5f9",
    "axes.labelcolor":"#bdb9d9","axes.facecolor":"#201a34","figure.facecolor":"#161227",
    "axes.edgecolor":"#504664","xtick.color":"#c7c1de","ytick.color":"#c7c1de",
    "axes.spines.top":False,"axes.spines.right":False,"legend.frameon":False})
fig, axs = plt.subplots(2,2,figsize=(12,7.8))
fig.subplots_adjust(left=.09,right=.97,top=.84,bottom=.13,hspace=.54,wspace=.24)
fig.text(.065,.929,"EVIDRA   /   Authentication model benchmark",fontsize=19,weight="bold")
fig.text(.065,.884,f"LANL    •    First six hours    /    {b['rows']:,} raw records    /    Five-minute source windows",color=aqua)
def bars(ax,title,labels,values,fmt,colors):
    ax.set_title(title,loc="left",pad=12,weight="bold")
    group=ax.bar(labels,values,color=colors,width=.54)
    ax.bar_label(group,labels=[format(v,fmt) for v in values],padding=5)
    ax.set_ylim(0,max(values)*1.28)
    ax.grid(axis="y",alpha=.13)
    ax.set_axisbelow(True)
labels=["Training","Validation","Test"]
trees=[str(r["trees"])+" trees" for r in runs]
bars(axs[0,0],"01    Chronological split  /  windows",labels,b['sizes'],",d",[pink,gold,aqua])
bars(axs[0,1],"02    Deployed forest  /  alerts (%)",labels,
     [100*a/n for a,n in zip(b['production_alerts'],b['sizes'])],".3f",[pink,gold,aqua])
bars(axs[1,0],"03    CPU model fit  /  seconds",trees,[r['fit'] for r in runs],".3f",pink)
bars(axs[1,1],"04    CPU test throughput  /  windows per second",trees,
     [b['sizes'][2]/r['test_seconds'] for r in runs],",.0f",aqua)
fig.text(.065,.043,"CPU comparison uses scikit-learn and median scoring time over five passes. Alert rate measures review volume, not accuracy.",color="#d5cbe9")
fig.savefig(OUT/"auth-benchmark.png",dpi=155)
plt.close(fig)

fig,axs=plt.subplots(1,2,figsize=(12,4.9))
fig.subplots_adjust(top=.76,left=.06,right=.985,bottom=.23,wspace=.13)
fig.text(.06,.89,"EVIDRA   /   Held-out classification performance",fontsize=19,weight="bold")
for ax,key in zip(axs,["cicids","hdfs"]):
    data=read(f"AI_Model/models/{key}_training_metadata.json")
    ax.set_title(data["dataset"],loc="left",pad=12)
    for i,(model,label,color) in enumerate(zip(["logistic_regression","random_forest","isolation_forest"],["Logistic regression","Random forest","Isolation forest"],[pink,aqua,gold])):
        vals=[100*data['metrics'][model][k] for k in ["accuracy","precision","recall","f1"]]
        bars_ = ax.bar(np.arange(4)+(i-1)*.27,vals,width=.25,label=label,color=color)
        ax.bar_label(bars_,fmt="%.1f",padding=4,fontsize=7)
    ax.set_xticks(range(4),["Accuracy","Precision","Recall","F1"])
    ax.set_ylim(0,114)
    ax.grid(axis='y',alpha=.12)
fig.legend(*axs[0].get_legend_handles_labels(),loc="lower center",ncol=3,bbox_to_anchor=(.5,.07))
fig.text(.06,.035,"Percentages rounded to one decimal. Saved 80/20 stratified splits. These are separate experiments from LANL authentication scoring.",fontsize=9)
fig.savefig(OUT/"classifier-results.png",dpi=155)
