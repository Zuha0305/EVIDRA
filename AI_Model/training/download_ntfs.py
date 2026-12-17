"""Download just the three FILE members used in the study from Mendeley v1."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import subprocess
import zlib
from .train_ntfs import BASE, SOURCES

URL = "https://data.mendeley.com/public-api/zip/8dfh724hvc/download/1"
# Raw DEFLATE ranges in the version 1 ZIP. Every decoded member must pass its CRC.
RANGES = [(921689910,44508298), (837522488,81620998), (3969110,93051061)]


def fetch(pair):
    start,end=pair
    part=BASE/str(start)
    if not part.exists() or part.stat().st_size!=end-start:
        subprocess.run(["curl.exe","-fsSL","--retry","4","--max-time","480",
                        "--range",f"{start}-{end-1}",URL,"-o",str(part)],check=True)
    if part.stat().st_size!=end-start:
        raise ValueError("Mendeley archive range changed. Use the full version 1 ZIP.")
    return part


def get_member(info, span):
    name,expected,_=info
    start,length=span
    dest=BASE/(name+".deflate")
    if dest.exists():
        print("Already present. Trainer verifies CRC before fitting",name)
        return
    tmp=dest.with_suffix(".part")
    size=8*1024*1024
    spans=[(n,min(n+size,start+length)) for n in range(start,start+length,size)]
    d=zlib.decompressobj(-15)
    crc=0
    digest=hashlib.sha256()
    with ThreadPoolExecutor(4) as pool,tmp.open("wb") as output:
        for part in pool.map(fetch,spans):
            with part.open("rb") as f:
                while block:=f.read(131072):
                    output.write(block)
                    raw=d.decompress(block)
                    crc=zlib.crc32(raw,crc)
                    digest.update(raw)
    if not d.eof or crc!=expected:
        raise ValueError("Archive integrity check failed for "+name)
    tmp.replace(dest)
    print(name,digest.hexdigest())


if __name__=="__main__":
    BASE.mkdir(parents=True,exist_ok=True)
    for info,span in zip(SOURCES,RANGES):
        get_member(info,span)
