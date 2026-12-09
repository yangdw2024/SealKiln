import argparse
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIR_NAMES = {
    '.git', 'runtime', '.venv', 'venv', '__pycache__', '.pytest_cache', 'dist', 'build', '.mypy_cache', '.ruff_cache',
}

EXCLUDED_REL_PREFIXES = (
    'deploy/systemd',
)

EXCLUDED_FILE_NAMES = {
    '.env', '.env.local', '.env.prod', '.DS_Store', 'Thumbs.db',
}

EXCLUDED_SUFFIXES = (
    '.pyc', '.pyo', '.pyd', '.db', '.db-wal', '.db-shm',
)


def should_exclude(rel_path: Path) -> bool:
    parts = rel_path.parts
    if any(part in EXCLUDED_DIR_NAMES or part.endswith('.egg-info') for part in parts):
        return True
    posix = rel_path.as_posix()
    for pref in EXCLUDED_REL_PREFIXES:
        if posix == pref or posix.startswith(pref + '/'):
            return True
    name = rel_path.name
    if name in EXCLUDED_FILE_NAMES or (name.startswith('.env.') and name != '.env.example'):
        return True
    if any(name.endswith(suf) for suf in EXCLUDED_SUFFIXES):
        return True
    return False


def collect_release_files(source_root: Path) -> list[Path]:
    root = source_root.resolve()
    collected: list[Path] = []
    for item in sorted(root.rglob('*')):
        if not item.is_file():
            continue
        rel = item.relative_to(root)
        if should_exclude(rel):
            continue
        collected.append(rel)
    return sorted(collected, key=lambda r: r.as_posix())


def resolve_default_tag(source_root: Path) -> str:
    try:
        proc = subprocess.run(['git', '-C', str(source_root), 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return time.strftime('%Y%m%d-%H%M%S', time.gmtime())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def build_release_tarball(source_root: Path, output_path: Path, prefix: str = 'auto-order-factory') -> dict[str, Any]:
    root = source_root.resolve()
    rel_files = collect_release_files(root)
    if not rel_files:
        raise RuntimeError(f'No releasable files found under {root}')
    clean_prefix = prefix.strip('/')
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.with_suffix(output_path.suffix + '.tmp')
    included_members: list[str] = []
    try:
        with tarfile.open(tmp_out, mode='w:gz', format=tarfile.PAX_FORMAT) as tf:
            for rel in rel_files:
                src = root / rel
                raw = src.read_bytes()
                if rel.suffix == '.sh' and b'\r\n' in raw:
                    raise ValueError(f'Shell script has Windows CRLF endings: {rel.as_posix()}')
                arcname = f'{clean_prefix}/{rel.as_posix()}' if clean_prefix else rel.as_posix()
                ti = tarfile.TarInfo(name=arcname)
                ti.size = len(raw)
                ti.mtime = int(src.stat().st_mtime)
                ti.mode = 0o755 if rel.suffix == '.sh' else 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = 'root'
                ti.gname = 'root'
                tf.addfile(ti, io.BytesIO(raw))
                included_members.append(arcname)
        tmp_out.replace(output_path)
    finally:
        if tmp_out.exists():
            tmp_out.unlink()

    digest = sha256_file(output_path)
    checksum_path = Path(str(output_path) + '.sha256')
    checksum_path.write_text(f'{digest}  {output_path.name}\n', encoding='utf-8', newline='\n')
    return {
        'archive_path': str(output_path.resolve()),
        'checksum_path': str(checksum_path.resolve()),
        'sha256': digest,
        'size_bytes': output_path.stat().st_size,
        'file_count': len(included_members),
        'members': included_members,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Build a clean tar.gz release bundle for Linux VPS deployment')
    parser.add_argument('--source', type=Path, default=ROOT)
    parser.add_argument('--output', type=Path, default=None)
    parser.add_argument('--tag', default=None)
    parser.add_argument('--prefix', default='auto-order-factory')
    parser.add_argument('--list', action='store_true', dest='list_members')
    parser.add_argument('--json', action='store_true', dest='as_json')
    args = parser.parse_args(argv)
    tag = args.tag or resolve_default_tag(args.source)
    out = args.output or (args.source / 'dist' / f'auto-order-factory-vps-{tag}.tar.gz')
    res = build_release_tarball(source_root=args.source, output_path=out, prefix=args.prefix)
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f'Built clean VPS release bundle: {res["archive_path"]}')
        print(f'  Files : {res["file_count"]}')
        print(f'  Size  : {res["size_bytes"]} bytes')
        print(f'  SHA256: {res["sha256"]}')
        print(f'  Digest: {res["checksum_path"]}')
        if args.list_members:
            print('  Members:')
            for m in res['members']:
                print(f'    - {m}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
