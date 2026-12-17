"""Fetch only data files. Publish each file after verifying its source digest."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

root = Path(__file__).resolve().parents[2]
cache = root/'local-data/datasets'
datasets = root/'AI_Model/dataset'


def fetch(url, dest, size, digest, algorithm='sha256'):
    dest.parent.mkdir(parents=True,exist_ok=True)
    partial = dest.with_suffix(dest.suffix+'.part')
    for attempt in range(7):
        file = dest if dest.exists() else partial
        if file.exists() and file.stat().st_size == size:
            with file.open('rb') as f:
                if hashlib.file_digest(f,algorithm).hexdigest()!=digest:
                    raise ValueError(file.name+' checksum mismatch')
            if file!=dest:
                file.replace(dest)
            print('Verified',dest.name,flush=True)
            return dest
        if dest.exists():
            raise ValueError('Unexpected existing file '+str(dest))
        if attempt == 6: break
        subprocess.run(['curl.exe','-fsSL','--max-time','1800','--speed-time','35','--speed-limit','2000',
                        '-C','-','-o',str(partial),url])
    raise RuntimeError(dest.name)


def hdfs():
    archive = fetch('https://zenodo.org/records/8196385/files/HDFS_v1.zip',
                    cache/'HDFS_v1.zip',186645559,'76a24b4d9a6164d543fb275f89773260','md5')
    target=datasets/'LogHub/HDFS_v1/preprocessed'
    target.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        for name in ('Event_occurrence_matrix.csv','anomaly_label.csv'):
            member, = [p for p in z.namelist() if Path(p).name==name and '__MACOSX' not in p]
            (target/name).write_bytes(z.read(member))


def cic(row):
    name=row['rfilename']
    assert Path(name).name==name
    fetch('https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/'+name,
          datasets/'CICIDS2017/MachineLearningCVE'/name,row['size'],row['lfs']['sha256'])


if __name__=='__main__':
    cache.mkdir(parents=True,exist_ok=True)
    meta=cache/'cic.json'
    if not meta.exists():
        subprocess.run(['curl.exe','-fsSL','https://huggingface.co/api/datasets/c01dsnap/CIC-IDS2017?blobs=true','-o',str(meta)],check=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        jobs=[pool.submit(hdfs)]
        jobs += [pool.submit(cic,r) for r in json.loads(meta.read_text(encoding='utf-8-sig'))['siblings'] if r['rfilename'].endswith('.csv')]
        assert len(jobs)==9
        for job in concurrent.futures.as_completed(jobs):
            job.result()
