import tarfile
from pathlib import Path
from typing import BinaryIO


def unpack_upload(upload: BinaryIO, destination: Path) -> None:
    with tarfile.open(fileobj=upload, mode="r:*") as archive:
        archive.extractall(destination)
