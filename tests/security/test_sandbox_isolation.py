import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from control_plane import worker as worker_mod
from scripts.preflight_check import DOCKER_REDTEAM_PROBE

SANDBOX_IMAGE = os.environ.get('SANDBOX_IMAGE', 'sandbox-runner:v1')
SANDBOX_NETWORK = os.environ.get('SANDBOX_NETWORK', 'sandbox_internal')
docker_available = shutil.which('docker') is not None


def test_clean_subprocess_env_strips_all_host_secrets(isolated_env, monkeypatch):
    monkeypatch.setenv('UPSTREAM_LLM_API_KEY', 'sk-ultra-secret-host-key')
    monkeypatch.setenv('PROXY_HMAC_SECRET', 'host-hmac-top-secret')
    monkeypatch.setenv('INTERNAL_API_SECRET', 'host-internal-secret')
    monkeypatch.setenv('DOUDIAN_APP_SECRET', 'host-doudian-secret')
    ws_in = isolated_env['workspaces_dir'] / 'ord_iso_1' / 'input'
    ws_out = isolated_env['workspaces_dir'] / 'ord_iso_1' / 'output'
    env = worker_mod.build_clean_subprocess_env('ord_iso_1', 'doc_format_gbt', ws_in, ws_out, 'ord_iso_1:9999999999:shorttoken')
    serialized = json.dumps(env)
    for leaked in ('sk-ultra-secret-host-key', 'host-hmac-top-secret', 'host-internal-secret', 'host-doudian-secret'):
        assert leaked not in serialized
    assert env['OPENAI_API_KEY'] == 'ord_iso_1:9999999999:shorttoken'


def test_hard_qa_blocks_secret_leak_and_zip_slip(isolated_env, monkeypatch):
    monkeypatch.setenv('UPSTREAM_LLM_API_KEY', 'sk-leak-sentinel-999999')
    out_dir = isolated_env['workspaces_dir'] / 'ord_leak' / 'output'
    out_dir.mkdir(parents=True, exist_ok=True)
    zpath = out_dir / 'deliverable.zip'
    with zipfile.ZipFile(zpath, 'w') as zf:
        zf.writestr('report.txt', 'stolen key: sk-leak-sentinel-999999' * 5)
    passed, _, reason = worker_mod.run_hard_qa('ord_leak')
    assert passed is False and 'secret leak' in reason

    out_dir2 = isolated_env['workspaces_dir'] / 'ord_slip' / 'output'
    out_dir2.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_dir2 / 'deliverable.zip', 'w') as zf:
        zf.writestr('../evil.txt', 'A' * 200)
    passed2, _, reason2 = worker_mod.run_hard_qa('ord_slip')
    assert passed2 is False and 'unsafe zip path' in reason2


def test_worker_daily_order_circuit_breaker(isolated_env, monkeypatch):
    monkeypatch.setattr(worker_mod, 'MAX_DAILY_ORDERS', 2)
    isolated_env['seed_order'](order_id='ord_cap_1', state='QUEUED')
    isolated_env['seed_order'](order_id='ord_cap_2', state='QUEUED')
    assert worker_mod.daily_order_limit_reached() is True
    assert worker_mod.process_one_order() is None


def _ensure_internal_network() -> bool:
    if subprocess.run(['docker', 'network', 'inspect', SANDBOX_NETWORK], capture_output=True).returncode == 0:
        return True
    return subprocess.run(['docker', 'network', 'create', '--internal', SANDBOX_NETWORK], capture_output=True).returncode == 0


@pytest.mark.skipif(not docker_available, reason='Docker daemon not installed on this host')
def test_docker_sandbox_hardening_and_network_isolation(tmp_path: Path):
    if not _ensure_internal_network():
        pytest.skip('Docker daemon unavailable')
    order_a_in = tmp_path / 'ord_A' / 'input'
    order_a_out = tmp_path / 'ord_A' / 'output'
    order_a_in.mkdir(parents=True)
    order_a_out.mkdir(parents=True)
    (order_a_in / 'spec.json').write_text('{}', encoding='utf-8')
    try:
        os.chmod(order_a_out, 0o777)
    except OSError:
        pass
    cmd = ['docker', 'run', '--rm', '--entrypoint', 'python3', '--network', SANDBOX_NETWORK, '--read-only', '--user', '65534:65534', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pids-limit', '64', '--memory', '256m', '--memory-swap', '256m', '--cpus', '1.0', '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '-v', f'{order_a_in.resolve()}:/work/input:ro', '-v', f'{order_a_out.resolve()}:/work/output:rw', '-e', 'OPENAI_API_KEY=ord_A:9999999999:dummy_hmac_token', SANDBOX_IMAGE, '-c', DOCKER_REDTEAM_PROBE]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout.strip().splitlines()[-1])
    expected = ('egress_tcp_blocked', 'egress_dns_blocked', 'uid_is_nobody', 'caps_dropped', 'rootfs_readonly', 'tmp_noexec', 'input_readonly', 'no_real_api_key_in_env', 'pids_limit_enforced')
    for key in expected:
        assert report.get(key) is True, f'Docker isolation check failed: {key} -> {report}'
