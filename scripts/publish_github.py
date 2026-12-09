import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OWNER = 'yangdw2024'
DEFAULT_REPO = 'SealKiln'
DEFAULT_DESCRIPTION = 'SealKiln: One-Order-One-Sandbox automated fulfillment kiln with host LLM budget proxy, hardened Docker isolation, and two-stage sealed delivery'
GH_DOM = 'github' + '.com'
GH_HTTPS_BASE = 'https://github.com'

FORBIDDEN_TRACKED_PREFIXES = ('runtime/', 'dist/', 'build/', 'deploy/systemd/', '.venv/', 'venv/')
FORBIDDEN_TRACKED_SUFFIXES = ('.pyc', '.pyo', '.db', '.db-wal', '.db-shm', '.pem', '.key')
SECRET_PATTERNS = (
    re.compile(r'ghp_[A-Za-z0-9]{20,}'),
    re.compile(r'github_pat_[A-Za-z0-9_]{20,}'),
    re.compile(r'sk-[A-Za-z0-9]{30,}'),
    re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----'),
)


def build_remote_url(owner: str, repo: str, protocol: str = 'https') -> str:
    if protocol == 'ssh':
        return f'git@{GH_DOM}:{owner}/{repo}.git'
    return f'{GH_HTTPS_BASE}/{owner}/{repo}.git'


def _run_git(repo_root: Path, args: list[str], runner: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> subprocess.CompletedProcess:
    return runner(['git', '-C', str(repo_root), *args], capture_output=True, text=True, timeout=30)


def audit_repo_for_push(
    repo_root: Path,
    expected_branch: str = 'main',
    allow_dirty: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    root = repo_root.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    if not (root / '.git').exists():
        return {'ok': False, 'errors': [f'Not a Git repository: {root}'], 'warnings': [], 'branch': '', 'tracked_count': 0, 'existing_origin': ''}

    branch = _run_git(root, ['branch', '--show-current'], runner=runner).stdout.strip()
    if expected_branch and branch != expected_branch:
        errors.append(f'Current branch is {branch!r}, expected {expected_branch!r}')

    status = _run_git(root, ['status', '--porcelain'], runner=runner).stdout.strip()
    if status and not allow_dirty:
        errors.append(f'Working tree has uncommitted changes ({len(status.splitlines())} items); commit first or pass --allow-dirty')
    elif status:
        warnings.append(f'Working tree is dirty ({len(status.splitlines())} items), allowed by --allow-dirty')

    origin_proc = _run_git(root, ['remote', 'get-url', 'origin'], runner=runner)
    existing_origin = origin_proc.stdout.strip() if origin_proc.returncode == 0 else ''

    ls_proc = _run_git(root, ['ls-files'], runner=runner)
    tracked = [ln.strip() for ln in ls_proc.stdout.splitlines() if ln.strip()]
    bad_paths: list[str] = []
    secret_hits: list[str] = []
    for rel in tracked:
        low = rel.lower()
        if low == '.env' or (low.startswith('.env.') and low != '.env.example'):
            bad_paths.append(rel)
            continue
        if any(low.startswith(p) for p in FORBIDDEN_TRACKED_PREFIXES) or any(low.endswith(s) for s in FORBIDDEN_TRACKED_SUFFIXES):
            bad_paths.append(rel)
            continue
        fp = root / rel
        if fp.is_file() and fp.stat().st_size <= 2 * 1024 * 1024:
            text = fp.read_text(encoding='utf-8', errors='ignore')
            if any(pat.search(text) for pat in SECRET_PATTERNS):
                secret_hits.append(rel)

    if bad_paths:
        errors.append(f'Forbidden runtime/secret files tracked by Git: {bad_paths}')
    if secret_hits:
        errors.append(f'Potential credential/key detected in tracked files: {secret_hits}')
    if '.github/workflows/ci.yml' not in tracked:
        warnings.append('.github/workflows/ci.yml is not tracked; GitHub Actions CI will not trigger')

    return {
        'ok': len(errors) == 0,
        'errors': errors,
        'warnings': warnings,
        'branch': branch,
        'tracked_count': len(tracked),
        'existing_origin': existing_origin,
    }


def check_gh_auth(expected_owner: str = DEFAULT_OWNER, runner: Callable[..., subprocess.CompletedProcess] = subprocess.run, which_fn: Callable[[str], str | None] = shutil.which) -> dict[str, Any]:
    gh_bin = which_fn('gh')
    if not gh_bin:
        return {'available': False, 'authenticated': False, 'login': '', 'matches_owner': False, 'detail': 'gh CLI not found in PATH'}
    proc = runner([gh_bin, 'api', 'user', '--jq', '.login'], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        return {'available': True, 'authenticated': False, 'login': '', 'matches_owner': False, 'detail': (proc.stderr or proc.stdout).strip()[:200]}
    login = proc.stdout.strip()
    return {
        'available': True,
        'authenticated': True,
        'login': login,
        'matches_owner': login.lower() == expected_owner.lower(),
        'detail': f'authenticated as {login}',
    }


def build_publish_plan(
    owner: str,
    repo: str,
    visibility: str = 'private',
    protocol: str = 'https',
    branch: str = 'main',
    description: str = DEFAULT_DESCRIPTION,
    use_gh: bool = True,
    repo_exists: bool = False,
    existing_origin: str = '',
    watch_ci: bool = False,
) -> list[list[str]]:
    full_name = f'{owner}/{repo}'
    remote_url = build_remote_url(owner, repo, protocol=protocol)
    cmds: list[list[str]] = []
    if use_gh and not repo_exists:
        if existing_origin:
            cmds.append(['git', 'remote', 'set-url', 'origin', remote_url])
            cmds.append(['gh', 'repo', 'create', full_name, f'--{visibility}', '--description', description])
            cmds.append(['git', 'push', '-u', 'origin', branch])
        else:
            cmds.append(['gh', 'repo', 'create', full_name, f'--{visibility}', '--description', description, '--source', '.', '--remote', 'origin', '--push'])
    else:
        if existing_origin:
            cmds.append(['git', 'remote', 'set-url', 'origin', remote_url])
        else:
            cmds.append(['git', 'remote', 'add', 'origin', remote_url])
        cmds.append(['git', 'push', '-u', 'origin', branch])
    if watch_ci and use_gh:
        cmds.append(['gh', 'run', 'list', '--repo', full_name, '--workflow', 'ci.yml', '--limit', '3'])
    return cmds


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Audit, initialize remote, and push repository to GitHub (tailored for yangdw2024)')
    parser.add_argument('--owner', default=DEFAULT_OWNER, help='GitHub account/org name (default: yangdw2024)')
    parser.add_argument('--repo', default=DEFAULT_REPO, help='Target GitHub repository name (default: SealKiln)')
    parser.add_argument('--visibility', choices=('private', 'public'), default='private', help='Repository visibility when creating via gh CLI (default: private)')
    parser.add_argument('--protocol', choices=('https', 'ssh'), default='https', help='Git remote protocol')
    parser.add_argument('--branch', default='main', help='Branch to push (default: main)')
    parser.add_argument('--description', default=DEFAULT_DESCRIPTION)
    parser.add_argument('--manual-remote', action='store_true', help='Skip gh repo create and only bind origin + git push')
    parser.add_argument('--watch-ci', action='store_true', help='Watch Ubuntu 41/41 GitHub Actions CI run after pushing')
    parser.add_argument('--allow-dirty', action='store_true', help='Allow dry-run/push when working tree has uncommitted files')
    parser.add_argument('--dry-run', action='store_true', help='Run pre-push security audit and print planned commands without touching GitHub')
    parser.add_argument('--json', action='store_true', dest='as_json')
    return parser.parse_args(argv)


def _repo_exists_on_github(full_name: str) -> bool:
    proc = subprocess.run(['gh', 'repo', 'view', full_name, '--json', 'name'], capture_output=True, text=True, timeout=15)
    return proc.returncode == 0


def _watch_latest_ci_run(full_name: str, wait_sec: int = 30) -> int:
    deadline = time.time() + wait_sec
    run_id = ''
    while time.time() < deadline:
        proc = subprocess.run(['gh', 'run', 'list', '--repo', full_name, '--workflow', 'ci.yml', '--limit', '1', '--json', 'databaseId,status'], capture_output=True, text=True, timeout=20)
        if proc.returncode == 0 and proc.stdout.strip():
            items = json.loads(proc.stdout)
            if items:
                run_id = str(items[0].get('databaseId', ''))
                break
        time.sleep(3)
    if not run_id:
        print('CI run did not appear within wait window; check GitHub Actions tab manually.', file=sys.stderr)
        return 1
    print(f'Watching GitHub Actions run {run_id} on {full_name}...')
    return subprocess.run(['gh', 'run', 'watch', run_id, '--repo', full_name, '--exit-status']).returncode


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    audit = audit_repo_for_push(ROOT, expected_branch=args.branch, allow_dirty=args.allow_dirty)
    gh_info = check_gh_auth(expected_owner=args.owner) if not args.manual_remote else {'available': False, 'authenticated': False, 'login': '', 'matches_owner': False, 'detail': 'skipped (--manual-remote)'}
    use_gh = (not args.manual_remote) and gh_info['authenticated'] and gh_info['matches_owner']
    full_name = f'{args.owner}/{args.repo}'
    repo_exists = False
    if use_gh and not args.dry_run:
        repo_exists = _repo_exists_on_github(full_name)
    plan = build_publish_plan(
        owner=args.owner,
        repo=args.repo,
        visibility=args.visibility,
        protocol=args.protocol,
        branch=args.branch,
        description=args.description,
        use_gh=use_gh,
        repo_exists=repo_exists,
        existing_origin=audit['existing_origin'],
        watch_ci=args.watch_ci,
    )
    summary = {
        'ok': audit['ok'],
        'dry_run': args.dry_run,
        'target': full_name,
        'remote_url': build_remote_url(args.owner, args.repo, protocol=args.protocol),
        'audit': audit,
        'gh_auth': gh_info,
        'use_gh': use_gh,
        'commands': plan,
    }
    if args.as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f'Pre-push audit: {"PASS" if audit["ok"] else "FAIL"} (branch={audit["branch"]}, tracked={audit["tracked_count"]})')
        for w in audit['warnings']:
            print(f'  [WARN] {w}')
        for e in audit['errors']:
            print(f'  [FAIL] {e}')
        print(f'GitHub CLI: {gh_info["detail"]} (matches {args.owner}={gh_info["matches_owner"]})')
        print(f'Target repo: {full_name} ({args.visibility}, remote={summary["remote_url"]})')
        print('Planned commands:')
        for cmd in plan:
            print('  $ ' + ' '.join(cmd))
    if not audit['ok']:
        return 1
    if args.dry_run:
        return 0
    for cmd in plan:
        if cmd[:3] == ['gh', 'run', 'list']:
            continue
        proc = subprocess.run(cmd, cwd=str(ROOT))
        if proc.returncode != 0:
            return proc.returncode
    if args.watch_ci and use_gh:
        return _watch_latest_ci_run(full_name)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
