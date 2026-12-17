"""Build the NTFS submission without local evidence, case databases or virtual environments."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = (
    "README.md", "requirements.txt", "start.ps1", "backend/app/*.py",
    "backend/app/templates/*.html", "backend/app/static/*.css", "backend/app/static/*.js",
    "backend/app/static/ntfs-results.png", "AI_Model/README.md", "AI_Model/ntfs_inventory.json", "AI_Model/models/*",
    "AI_Model/training/train_ntfs.py", "AI_Model/training/download_ntfs.py",
    "AI_Model/training/train_auth.py", "AI_Model/training/gpu_forest.py",
    "samples/ntfs_file.csv", "samples/auth-demo.csv", "samples/lanl-auth.csv",
    "tests/requirements.txt", "tests/__init__.py", "tests/verify_ntfs.py",
    "tests/verify_layout_memory.py", "tests/verify_mft.py", "tests/verify_images.py", "tests/verify_investigation.py",
    "submission/NTFS-example.pdf", "submission/scenarios.json", "submission/package_ntfs.py",
)


def build():
    dest = ROOT/"submission/ForensiX-NTFS.zip"
    with ZipFile(dest, "w", ZIP_DEFLATED) as archive:
        for pattern in INCLUDE:
            paths = sorted(ROOT.glob(pattern))
            if not paths:
                raise FileNotFoundError(pattern)
            for path in paths:
                if path.is_file() and path.resolve().is_relative_to(ROOT):
                    archive.write(path,path.relative_to(ROOT))
    with ZipFile(dest) as archive:
        if archive.testzip() is not None:
            raise ValueError("ZIP integrity check failed")
        print(dest.name,len(archive.namelist()),"files",dest.stat().st_size,"bytes")


if __name__ == "__main__":
    build()
