import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SECRETS = (
    'PROXY_HMAC_SECRET',
    'PICKUP_CODE_SALT',
    'INTERNAL_API_SECRET',
    'WEB_WEBHOOK_SECRET',
    'XIANYU_BRIDGE_SECRET',
    'ADMIN_API_TOKEN',
)

WEAK_SUBSTRINGS = (
    'change-me', 'replace-', 'local-dev', 'dev-', 'redteam-', 'placeholder', 'example', 'password', '123456', 'test-secret',
)

PLACEHOLDER_DOMAIN = 'deliver.yourdomain.com'

DOCKER_REDTEAM_PROBE = (
    'import json, os, socket, stat, subprocess; r={}; '
    '\ntry:\n s=socket.create_connection(("1.1.1.1",443),timeout=2); s.close(); r["egress_tcp_blocked"]=False\nexcept OSError:\n r["egress_tcp_blocked"]=True\n'
    'try:\n socket.getaddrinfo("exfil.example.com",80); r["egress_dns_blocked"]=False\nexcept OSError:\n r["egress_dns_blocked"]=True\n'
    'r["uid_is_nobody"]=(os.getuid()==65534 and os.geteuid()==65534)\n'
    'cap="";\nwith open("/proc/self/status") as f:\n for ln in f:\n  if ln.startswith("CapEff:"): cap=ln.split(":",1)[1].strip()\n'
    'r["caps_dropped"]=(cap=="0000000000000000")\n'
    'try:\n open("/etc/pwned","w").write("x"); r["rootfs_readonly"]=False\nexcept OSError:\n r["rootfs_readonly"]=True\n'
    'try:\n p="/tmp/p.sh"; open(p,"w").write("#!/bin/sh\\necho X\\n"); os.chmod(p,stat.S_IRWXU); subprocess.run([p],check=True); r["tmp_noexec"]=False\nexcept OSError:\n r["tmp_noexec"]=True\n'
    'try:\n open("/work/input/t.txt","w").write("x"); r["input_readonly"]=False\nexcept OSError:\n r["input_readonly"]=True\n'
    'r["no_real_api_key_in_env"]=("sk-real-secret" not in json.dumps(dict(os.environ)))\n'
    'ps=[]; blk=False\ntry:\n for _ in range(90): ps.append(subprocess.Popen(["sleep","2"]))\nexcept OSError:\n blk=True\nfinally:\n for pr in ps: pr.kill(); pr.wait()\n'
    'r["pids_limit_enforced"]=blk; print(json.dumps(r))'
)


def parse_env_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        data[k.strip()] = v.strip().strip(chr(39)).strip(chr(34))
    return data


def init_strong_env(env_path: Path, example_path: Path, force: bool = False, prod_mode: bool = True) -> dict[str, str]:
    if env_path.exists() and not force:
        raise FileExistsError(f'{env_path} already exists (pass --force to overwrite)')
    base_lines = example_path.read_text(encoding='utf-8').splitlines() if example_path.is_file() else []
    generated = {k: secrets.token_urlsafe(32) for k in REQUIRED_SECRETS}
    out_lines: list[str] = []
    seen: set[str] = set()
    for raw in base_lines:
        stripped = raw.strip()
        if stripped and not stripped.startswith('#') and '=' in stripped:
            k, _ = stripped.split('=', 1)
            key = k.strip()
            seen.add(key)
            if key in generated:
                out_lines.append(f'{key}={generated[key]}')
                continue
            if key == 'SANDBOX_BACKEND' and prod_mode:
                out_lines.append('SANDBOX_BACKEND=docker')
                continue
        out_lines.append(raw)
    for key, val in generated.items():
        if key not in seen:
            out_lines.append(f'{key}={val}')
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text('\n'.join(out_lines) + '\n', encoding='utf-8', newline='\n')
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    return generated


def _check(name: str, ok: bool, detail: str, severity: str = 'error') -> dict[str, Any]:
    return {'name': name, 'status': 'PASS' if ok else ('WARN' if severity == 'warn' else 'FAIL'), 'detail': detail}


def _is_weak_secret(val: str) -> str | None:
    if not val:
        return 'missing'
    if len(val) < 24:
        return f'too short ({len(val)} < 24)'
    low = val.lower()
    for pat in WEAK_SUBSTRINGS:
        if pat in low:
            return f'contains weak placeholder ({pat})'
    if len(set(val)) < 10:
        return f'low entropy ({len(set(val))} unique chars)'
    return None


def audit_secrets(env_map: dict[str, str], mode: str = 'prod', strict_upstream: bool = False) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    seen_vals: dict[str, str] = {}
    for key in REQUIRED_SECRETS:
        val = env_map.get(key, '').strip()
        weak = _is_weak_secret(val)
        if weak:
            checks.append(_check(f'secret:{key}', False, weak))
        elif val in seen_vals:
            checks.append(_check(f'secret:{key}', False, f'reused secret value with {seen_vals[val]}'))
        else:
            seen_vals[val] = key
            checks.append(_check(f'secret:{key}', True, f'strong ({len(val)} chars)'))

    up_key = env_map.get('UPSTREAM_LLM_API_KEY', '').strip()
    up_weak = (not up_key) or any(p in up_key.lower() for p in ('replace', 'placeholder', 'change-me'))
    if up_weak:
        checks.append(_check('secret:UPSTREAM_LLM_API_KEY', False, 'placeholder or missing (optional for offline deterministic SKUs)', severity='error' if strict_upstream else 'warn'))
    else:
        checks.append(_check('secret:UPSTREAM_LLM_API_KEY', True, 'configured'))

    backend = env_map.get('SANDBOX_BACKEND', 'auto').strip().lower()
    if mode == 'prod' and backend == 'subprocess':
        checks.append(_check('config:SANDBOX_BACKEND', False, 'subprocess backend is forbidden in prod mode; use docker'))
    else:
        checks.append(_check('config:SANDBOX_BACKEND', True, f'backend={backend}'))

    try:
        cap = int(env_map.get('MAX_DAILY_ORDERS', '15'))
        cap_ok = 1 <= cap <= 500
        checks.append(_check('config:MAX_DAILY_ORDERS', cap_ok, f'daily_cap={cap}'))
    except ValueError:
        checks.append(_check('config:MAX_DAILY_ORDERS', False, 'not an integer'))
    return checks


def audit_caddyfile(caddyfile_path: Path, mode: str = 'prod', allow_placeholder_domain: bool = False) -> list[dict[str, Any]]:
    if not caddyfile_path.is_file():
        return [_check('caddy:file', False, f'missing {caddyfile_path}')]
    text = caddyfile_path.read_text(encoding='utf-8')
    checks: list[dict[str, Any]] = [_check('caddy:file', True, str(caddyfile_path))]
    blocks_internal = ('/internal/*' in text) and ('/admin*' in text) and ('403' in text)
    checks.append(_check('caddy:block_internal_and_admin', blocks_internal, 'public edge blocks /internal/* and /admin* with 403'))
    headers_ok = all(h in text for h in ('Strict-Transport-Security', 'X-Content-Type-Options', 'X-Frame-Options', 'Content-Security-Policy'))
    checks.append(_check('caddy:security_headers', headers_ok, 'HSTS + nosniff + DENY + CSP headers present'))
    has_placeholder = PLACEHOLDER_DOMAIN in text
    if mode == 'prod' and has_placeholder and not allow_placeholder_domain:
        checks.append(_check('caddy:domain', False, f'still using placeholder domain {PLACEHOLDER_DOMAIN}'))
    else:
        checks.append(_check('caddy:domain', True, 'domain configured' if not has_placeholder else 'placeholder allowed'))
    return checks


def audit_docker_and_sandbox(
    image: str = 'sandbox-runner:v1',
    network: str = 'sandbox_internal',
    require_docker: bool = True,
    run_probe: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if which_fn('docker') is None:
        return [_check('docker:binary', False, 'docker CLI not found in PATH', severity='error' if require_docker else 'warn')]
    info = runner(['docker', 'info', '--format', '{{.ServerVersion}}'], capture_output=True, text=True, timeout=10)
    if info.returncode != 0:
        return [_check('docker:daemon', False, f'daemon unreachable: {(info.stderr or info.stdout).strip()[:160]}', severity='error' if require_docker else 'warn')]
    checks.append(_check('docker:daemon', True, f'server={info.stdout.strip()}'))
    img = runner(['docker', 'image', 'inspect', image, '--format', '{{.Config.User}}'], capture_output=True, text=True, timeout=10)
    if img.returncode != 0:
        checks.append(_check('docker:sandbox_image', False, f'image {image} not built'))
    else:
        user_val = img.stdout.strip()
        checks.append(_check('docker:sandbox_image', user_val == '65534:65534', f'image={image} user={user_val or "root"}'))
    net = runner(['docker', 'network', 'inspect', network, '--format', '{{.Internal}}'], capture_output=True, text=True, timeout=10)
    if net.returncode != 0:
        checks.append(_check('docker:sandbox_network', False, f'network {network} not found'))
    else:
        is_internal = net.stdout.strip().lower() == 'true'
        checks.append(_check('docker:sandbox_network', is_internal, f'network={network} internal={net.stdout.strip()}'))
    if not run_probe or any(c['status'] == 'FAIL' for c in checks):
        return checks
    with tempfile.TemporaryDirectory(prefix='aof_probe_') as tmp:
        in_dir = Path(tmp) / 'input'
        out_dir = Path(tmp) / 'output'
        in_dir.mkdir(parents=True)
        out_dir.mkdir(parents=True)
        (in_dir / 'spec.json').write_text('{}', encoding='utf-8')
        try:
            os.chmod(out_dir, 0o777)
        except OSError:
            pass
        cmd = ['docker', 'run', '--rm', '--entrypoint', 'python3', '--network', network, '--read-only', '--user', '65534:65534', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pids-limit', '64', '--memory', '256m', '--memory-swap', '256m', '--cpus', '1.0', '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '-v', f'{in_dir.resolve()}:/work/input:ro', '-v', f'{out_dir.resolve()}:/work/output:rw', '-e', 'OPENAI_API_KEY=ord_probe:9999999999:dummy', image, '-c', DOCKER_REDTEAM_PROBE]
        proc = runner(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            checks.append(_check('docker:redteam_probe', False, f'probe exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}'))
            return checks
        try:
            report = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception as exc:
            checks.append(_check('docker:redteam_probe', False, f'invalid probe output: {exc}'))
            return checks
        expected_keys = ('egress_tcp_blocked', 'egress_dns_blocked', 'uid_is_nobody', 'caps_dropped', 'rootfs_readonly', 'tmp_noexec', 'input_readonly', 'no_real_api_key_in_env', 'pids_limit_enforced')
        failed = [k for k in expected_keys if report.get(k) is not True]
        checks.append(_check('docker:redteam_probe', len(failed) == 0, '9/9 isolation checks passed' if not failed else f'failed checks: {failed}'))
    return checks


def run_preflight(
    env_file: Path,
    caddyfile: Path,
    mode: str = 'prod',
    require_docker: bool = False,
    run_docker_probe: bool = False,
    strict_upstream: bool = False,
    allow_placeholder_domain: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    if not env_file.is_file():
        checks.append(_check('env:file', False, f'missing {env_file} (run --init-env first)'))
        env_map: dict[str, str] = {}
    else:
        checks.append(_check('env:file', True, str(env_file)))
        env_map = parse_env_file(env_file)
    checks.extend(audit_secrets(env_map, mode=mode, strict_upstream=strict_upstream))
    checks.extend(audit_caddyfile(caddyfile, mode=mode, allow_placeholder_domain=allow_placeholder_domain))
    if require_docker or run_docker_probe:
        image = env_map.get('SANDBOX_IMAGE', 'sandbox-runner:v1')
        network = env_map.get('SANDBOX_NETWORK', 'sandbox_internal')
        checks.extend(audit_docker_and_sandbox(image=image, network=network, require_docker=require_docker, run_probe=run_docker_probe, runner=runner, which_fn=which_fn))
    fails = [c for c in checks if c['status'] == 'FAIL']
    warns = [c for c in checks if c['status'] == 'WARN']
    return {'ok': len(fails) == 0, 'mode': mode, 'failed_count': len(fails), 'warn_count': len(warns), 'checks': checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Auto Order Factory pre-flight security & deployment checker')
    parser.add_argument('--init-env', action='store_true', help='Generate strong random secrets into .env from .env.example')
    parser.add_argument('--force', action='store_true', help='Overwrite existing .env when used with --init-env')
    parser.add_argument('--mode', choices=('dev', 'prod'), default='prod')
    parser.add_argument('--env-file', type=Path, default=ROOT / '.env')
    parser.add_argument('--caddyfile', type=Path, default=ROOT / 'infra' / 'Caddyfile')
    parser.add_argument('--require-docker', action='store_true')
    parser.add_argument('--run-docker-probe', action='store_true')
    parser.add_argument('--strict-upstream', action='store_true')
    parser.add_argument('--allow-placeholder-domain', action='store_true')
    parser.add_argument('--json', action='store_true', dest='as_json')
    args = parser.parse_args(argv)
    if args.init_env:
        try:
            gen = init_strong_env(args.env_file, ROOT / '.env.example', force=args.force, prod_mode=(args.mode == 'prod'))
        except FileExistsError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(f'Initialized strong secrets in {args.env_file} ({len(gen)} secrets generated, chmod 600).')
        return 0
    result = run_preflight(env_file=args.env_file, caddyfile=args.caddyfile, mode=args.mode, require_docker=args.require_docker, run_docker_probe=args.run_docker_probe, strict_upstream=args.strict_upstream, allow_placeholder_domain=args.allow_placeholder_domain)
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for c in result['checks']:
            print(f'[{c["status"]:4s}] {c["name"]}: {c["detail"]}')
        print(f'\nPre-flight verdict: {"PASS" if result["ok"] else "FAIL"} (fails={result["failed_count"]}, warns={result["warn_count"]})')
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
