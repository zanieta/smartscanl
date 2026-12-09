"""Identify one owner-supplied Bootstrap asset without contacting any website."""
import argparse
from pathlib import Path
from scanner.bootstrap_fingerprints import identify_bytes, license_version


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file",type=Path)
    path=parser.parse_args().file
    if not path.is_file():
        parser.error("Expected a regular local file.")
    try:
        with path.open("rb") as stream:
            content=stream.read(2*1024*1024+1)
    except OSError:
        parser.error("Unable to read the local file.")
    if len(content)>2*1024*1024:
        parser.error("File exceeds 2 MiB.")
    match=identify_bytes(content)
    if match:
        print(f"Exact file match: Bootstrap {match[0]} ({match[1]}).")
    elif version:=license_version(content):
        print(f"File banner declares Bootstrap {version}. No exact catalog match; build not verified.")
    else:
        print("No catalog match or recognized banner. Version not established.")
    return 0 if match else 1


if __name__=="__main__":
    raise SystemExit(main())
