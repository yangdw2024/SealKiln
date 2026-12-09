import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import preflight_check as pf
from scripts import run_local_stack as local_stack

ROOT = Path(__file__).resolve().parent.parent.parent


def _cp(rc: int = 0, stdout: str = '', stderr: str = '') -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


def test_preflight_init_env_and_secret_strength_audit(tmp_path: Path):
    env_file = tmp_path / '.env'
    caddy_file = tmp_path / 'Caddyfile'
    prod_caddy = (ROOT / 'infra' / 'Caddyfile').read_text(encoding='utf-8').replace(pf.PLACEHOLDER_DOMAIN, 'orders.realshop.net')
    caddy_file.write_text(prod_caddy, encoding='utf-8')

    # 1. Generate strong secrets from .env.example
    gen = pf.init_strong_env(env_file, ROOT / '.env.example', prod_mode=True)
    assert len(gen) == len(pf.REQUIRED_SECRETS)
    # Re-running without force must refuse overwrite
    with pytest.raises(FileExistsError):
        pf.init_strong_env(env_file, ROOT / '.env.example', force=False)

    # 2. Strong prod env passes preflight (upstream key missing is WARN unless strict)
    res = pf.run_preflight(env_file=env_file, caddyfile=caddy_file, mode='prod')
    assert res['ok'] is True and res['failed_count'] == 0, res

    # 3. Strict upstream mode fails until real UPSTREAM_LLM_API_KEY is set
    res_strict = pf.run_preflight(env_file=env_file, caddyfile=caddy_file, mode='prod', strict_upstream=True)
    assert res_strict['ok'] is False

    # 4. Weak placeholder, short secret, reused secret, and subprocess backend in prod must FAIL
    weak_env = tmp_path / 'weak.env'
    weak_env.write_text('\n'.join([
        'PROXY_HMAC_SECRET=change-me-proxy-hmac-secret-1234567890',
        'PICKUP_CODE_SALT=short',
        'INTERNAL_API_SECRET=A1b2C3d4E5f6G7h8I9j0K1l2M3n4',
        'WEB_WEBHOOK_SECRET=A1b2C3d4E5f6G7h8I9j0K1l2M3n4',
        'XIANYU_BRIDGE_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'ADMIN_API_TOKEN=Z9y8X7w6V5u4T3s2R1q0P9o8N7m6',
        'SANDBOX_BACKEND=subprocess',
    ]) + '\n', encoding='utf-8')
    res_weak = pf.run_preflight(env_file=weak_env, caddyfile=caddy_file, mode='prod')
    assert res_weak['ok'] is False
    failed_names = {c['name'] for c in res_weak['checks'] if c['status'] == 'FAIL'}
    assert {'secret:PROXY_HMAC_SECRET', 'secret:PICKUP_CODE_SALT', 'secret:WEB_WEBHOOK_SECRET', 'secret:XIANYU_BRIDGE_SECRET', 'config:SANDBOX_BACKEND'} <= failed_names


def test_preflight_caddyfile_audit(tmp_path: Path):
    # Repo default Caddyfile has placeholder domain -> fails prod unless allow_placeholder_domain=True
    c1 = pf.audit_caddyfile(ROOT / 'infra' / 'Caddyfile', mode='prod', allow_placeholder_domain=False)
    assert any(c['name'] == 'caddy:domain' and c['status'] == 'FAIL' for c in c1)
    c2 = pf.audit_caddyfile(ROOT / 'infra' / 'Caddyfile', mode='prod', allow_placeholder_domain=True)
    assert all(c['status'] == 'PASS' for c in c2)

    # Unsafe Caddyfile missing /admin* block fails
    bad_caddy = tmp_path / 'bad.caddy'
    bad_caddy.write_text('orders.realshop.net { reverse_proxy 127.0.0.1:8082 }', encoding='utf-8')
    c3 = pf.audit_caddyfile(bad_caddy, mode='prod')
    failed = {c['name'] for c in c3 if c['status'] == 'FAIL'}
    assert {'caddy:block_internal_and_admin', 'caddy:security_headers'} <= failed


def test_preflight_docker_and_nine_point_redteam_probe_mocked():
    all_green = json.dumps({
        'egress_tcp_blocked': True, 'egress_dns_blocked': True, 'uid_is_nobody': True,
        'caps_dropped': True, 'rootfs_readonly': True, 'tmp_noexec': True,
        'input_readonly': True, 'no_real_api_key_in_env': True, 'pids_limit_enforced': True,
    })
    seen_cmds: list[list[str]] = []
    def fake_ok_runner(cmd, **_kw):
        seen_cmds.append(list(cmd))
        if cmd[:2] == ['docker', 'info']:
            return _cp(0, '27.3.1\n')
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return _cp(0, '65534:65534\n')
        if cmd[:3] == ['docker', 'network', 'inspect']:
            return _cp(0, 'true\n')
        if cmd[:2] == ['docker', 'run']:
            return _cp(0, all_green + '\n')
        return _cp(1, stderr='unexpected cmd')
    checks = pf.audit_docker_and_sandbox(runner=fake_ok_runner, which_fn=lambda _: '/usr/bin/docker')
    assert all(c['status'] == 'PASS' for c in checks), checks
    run_cmd = [c for c in seen_cmds if c[:2] == ['docker', 'run']][0]
    assert '--entrypoint' in run_cmd and '--read-only' in run_cmd and '--cap-drop' in run_cmd

    # Misconfigured non-internal network & root image must FAIL and skip probe
    def fake_bad_runner(cmd, **_kw):
        if cmd[:2] == ['docker', 'info']:
            return _cp(0, '27.3.1\n')
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return _cp(0, '0:0\n')
        if cmd[:3] == ['docker', 'network', 'inspect']:
            return _cp(0, 'false\n')
        return _cp(1, stderr='should not run probe')
    bad_checks = pf.audit_docker_and_sandbox(runner=fake_bad_runner, which_fn=lambda _: '/usr/bin/docker')
    failed = {c['name'] for c in bad_checks if c['status'] == 'FAIL'}
    assert {'docker:sandbox_image', 'docker:sandbox_network'} <= failed

    # Probe reporting egress leak must FAIL
    leaked = json.dumps({'egress_tcp_blocked': False, 'egress_dns_blocked': True, 'uid_is_nobody': True, 'caps_dropped': True, 'rootfs_readonly': True, 'tmp_noexec': True, 'input_readonly': True, 'no_real_api_key_in_env': True, 'pids_limit_enforced': True})
    def fake_leak_runner(cmd, **_kw):
        if cmd[:2] == ['docker', 'run']:
            return _cp(0, leaked)
        return fake_ok_runner(cmd)
    leak_checks = pf.audit_docker_and_sandbox(runner=fake_leak_runner, which_fn=lambda _: '/usr/bin/docker')
    assert any(c['name'] == 'docker:redteam_probe' and c['status'] == 'FAIL' and 'egress_tcp_blocked' in c['detail'] for c in leak_checks)


def test_deploy_vps_script_lf_hardening_and_bash_syntax():
    script = ROOT / 'deploy' / 'deploy_vps.sh'
    raw = script.read_bytes()
    assert b'\r\n' not in raw, 'deploy_vps.sh must use Unix LF line endings'
    text = raw.decode('utf-8')
    for token in ('set -euo pipefail', '--internal', 'sandbox-runner:v1', 'preflight_check.py', '--run-docker-probe', 'chmod 600', 'aof-llm-proxy', '--host $BRIDGE_GW --port 8081', 'aof-xianyu-bridge'):
        assert token in text, f'Missing expected hardening step in deploy_vps.sh: {token}'
    git_bash = Path(r'C:\Program Files\Git\bin\bash.exe')
    bash_bin = str(git_bash) if git_bash.is_file() else shutil.which('bash')
    if bash_bin:
        proc = subprocess.run([bash_bin, '-n', str(script)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr
    # Also validate GitHub Actions CI workflow YAML, zero-skipped gate, and Docker hardening steps
    import yaml
    ci_file = ROOT / '.github' / 'workflows' / 'ci.yml'
    ci_raw = ci_file.read_text(encoding='utf-8')
    assert b'\r\n' not in ci_file.read_bytes(), 'ci.yml must use Unix LF line endings'
    ci_doc = yaml.safe_load(ci_raw)
    job = ci_doc['jobs']['redteam-and-deploy-qa']
    assert job['runs-on'] == 'ubuntu-latest'
    assert job['env']['SANDBOX_IMAGE'] == 'sandbox-runner:v1'
    assert job['env']['SANDBOX_NETWORK'] == 'sandbox_internal'
    for req_tok in ('docker build', '--internal', '--run-docker-probe', 'assert skipped == 0', 'assert total >= 48'):
        assert req_tok in ci_raw, f'Missing CI token: {req_tok}'
    if bash_bin:
        for step in job['steps']:
            if 'run' in step:
                sp = subprocess.run([bash_bin, '-n'], input=step['run'], text=True, capture_output=True, timeout=15)
                assert sp.returncode == 0, (step.get('name'), sp.stderr)
    # Also validate GitHub publish helper defaults, remote URL formatting, and pre-push audit
    from scripts import publish_github as pub
    assert pub.DEFAULT_OWNER == 'yangdw2024'
    assert pub.parse_args([]).visibility == 'private'
    assert pub.build_remote_url('yangdw2024', 'demo', 'ssh') == 'git@github.com:yangdw2024/demo.git'
    plan_gh = pub.build_publish_plan('yangdw2024', 'demo', visibility='private', use_gh=True, watch_ci=True)
    assert plan_gh[0][:4] == ['gh', 'repo', 'create', 'yangdw2024/demo'] and '--private' in plan_gh[0]
    assert any(c[:3] == ['gh', 'run', 'list'] for c in plan_gh)
    repo_audit = pub.audit_repo_for_push(ROOT, expected_branch='', allow_dirty=True)
    assert repo_audit['ok'] is True, repo_audit
    assert (ROOT / 'docs' / 'GITHUB_CI_GUIDE.md').is_file()


def test_run_local_stack_optional_xianyu_bridge_and_dry_run(monkeypatch):
    specs_default = local_stack.build_process_specs(with_xianyu_bridge=False)
    assert [n for n, _ in specs_default] == ['llm_proxy', 'delivery_gateway', 'webhook_server', 'worker']
    specs_with = local_stack.build_process_specs(with_xianyu_bridge=True)
    assert [n for n, _ in specs_with] == ['llm_proxy', 'delivery_gateway', 'webhook_server', 'worker', 'xianyu_bridge']
    assert 'bridges.xianyu_local_bridge' in specs_with[-1][1]

    monkeypatch.setenv('ENABLE_XIANYU_BRIDGE', '1')
    assert local_stack.parse_args([]).with_xianyu_bridge is True
    monkeypatch.delenv('ENABLE_XIANYU_BRIDGE', raising=False)
    assert local_stack.parse_args([]).with_xianyu_bridge is False
    assert local_stack.parse_args(['--with-xianyu-bridge']).with_xianyu_bridge is True

    proc = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'run_local_stack.py'), '--dry-run', '--with-xianyu-bridge'], capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert '[xianyu_bridge]' in proc.stdout and 'bridges.xianyu_local_bridge' in proc.stdout


def test_package_vps_release_excludes_runtime_secrets_and_caches(tmp_path: Path):
    import tarfile
    from scripts import package_vps_release as pkg

    # 1. Build real archive from repo root into temp dir
    out_tar = tmp_path / 'release.tar.gz'
    res = pkg.build_release_tarball(source_root=ROOT, output_path=out_tar, prefix='auto-order-factory')
    assert out_tar.is_file() and Path(res['checksum_path']).is_file()
    assert res['sha256'] in Path(res['checksum_path']).read_text(encoding='utf-8')

    with tarfile.open(out_tar, 'r:gz') as tf:
        infos = {m.name: m for m in tf.getmembers()}
    assert 'auto-order-factory/deploy/deploy_vps.sh' in infos
    assert infos['auto-order-factory/deploy/deploy_vps.sh'].mode == 0o755
    assert 'auto-order-factory/infra/Caddyfile' in infos
    assert 'auto-order-factory/sandbox/Dockerfile' in infos
    assert 'auto-order-factory/.env.example' in infos
    for name in infos:
        assert '/runtime/' not in name and not name.endswith('/.env')
        assert '__pycache__' not in name and '.pytest_cache' not in name and '/.git/' not in name and '/dist/' not in name

    # 2. Synthetic dirty tree with .env, runtime/, __pycache__, .pytest_cache, .git, deploy/systemd
    dirty = tmp_path / 'dirty_repo'
    for rel, content in [
        ('.env', 'UPSTREAM_LLM_API_KEY=sk-must-not-package'),
        ('.env.prod', 'SECRET=1'),
        ('.env.example', 'PROXY_HMAC_SECRET=example'),
        ('runtime/factory.db', 'sqlite'),
        ('control_plane/__pycache__/db.cpython-313.pyc', 'pyc'),
        ('.pytest_cache/README.md', 'cache'),
        ('.git/HEAD', 'ref: refs/heads/main'),
        ('deploy/systemd/aof-worker.service', 'unit'),
        ('dist/old.tar.gz', 'old'),
        ('deploy/deploy_vps.sh', '#!/usr/bin/env bash\necho ok\n'),
        ('app.py', 'print(1)\n'),
    ]:
        fp = dirty / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding='utf-8', newline='\n')
    out2 = tmp_path / 'dirty_clean.tar.gz'
    r2 = pkg.build_release_tarball(source_root=dirty, output_path=out2, prefix='pkg')
    assert r2['members'] == ['pkg/.env.example', 'pkg/app.py', 'pkg/deploy/deploy_vps.sh']

    # 3. Shell script with Windows CRLF must fail fast
    (dirty / 'deploy' / 'deploy_vps.sh').write_bytes(b'#!/usr/bin/env bash\r\necho bad\r\n')
    with pytest.raises(ValueError, match='CRLF'):
        pkg.build_release_tarball(source_root=dirty, output_path=tmp_path / 'fail.tar.gz')


def test_run_local_stack_with_xianyu_cdp_auto_enables_bridge_and_port(monkeypatch):
    specs = local_stack.build_process_specs(with_xianyu_cdp=True, cdp_port=9333)
    assert [n for n, _ in specs] == ['llm_proxy', 'delivery_gateway', 'webhook_server', 'worker', 'xianyu_bridge', 'xianyu_cdp']
    cdp_cmd = specs[-1][1]
    assert 'bridges.xianyu_cdp_collector' in cdp_cmd
    assert '--cdp-host' in cdp_cmd and '127.0.0.1' in cdp_cmd
    assert '--cdp-port' in cdp_cmd and '9333' in cdp_cmd

    monkeypatch.delenv('ENABLE_XIANYU_BRIDGE', raising=False)
    monkeypatch.delenv('ENABLE_XIANYU_CDP', raising=False)
    monkeypatch.delenv('XIANYU_CDP_PORT', raising=False)
    parsed = local_stack.parse_args(['--with-xianyu-cdp', '--cdp-port', '9333'])
    assert parsed.with_xianyu_cdp is True and parsed.with_xianyu_bridge is True and parsed.cdp_port == 9333

    monkeypatch.setenv('ENABLE_XIANYU_CDP', '1')
    monkeypatch.setenv('XIANYU_CDP_PORT', '9444')
    env_parsed = local_stack.parse_args([])
    assert env_parsed.with_xianyu_cdp is True and env_parsed.with_xianyu_bridge is True and env_parsed.cdp_port == 9444

    proc = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'run_local_stack.py'), '--dry-run', '--with-xianyu-cdp', '--cdp-port', '9333'], capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert '[xianyu_bridge]' in proc.stdout and 'bridges.xianyu_local_bridge' in proc.stdout
    assert '[xianyu_cdp]' in proc.stdout and 'bridges.xianyu_cdp_collector --cdp-host 127.0.0.1 --cdp-port 9333' in proc.stdout
