import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / 'tests' / 'samples'
EXAMPLES = ROOT.parent / 'contracts' / 'examples' / 'findings.jsonl'


@pytest.mark.parametrize('sample, expected', [
    ('report_all_pass.txt', {
        'fw.status': 'PASS', 'ssh.password_auth': 'PASS',
        'ssh.pubkey_auth': 'PASS', 'ssh.root_login': 'PASS',
        'port.listener': 'INFO', 'ssh.exposure': 'INFO',
        'fw.ssh_rule': 'PASS',
    }),
    ('report_fw_inactive.txt', {
        'fw.status': 'WARNING', 'ssh.password_auth': 'PASS',
        'ssh.pubkey_auth': 'PASS', 'ssh.root_login': 'PASS',
        'port.listener': 'INFO', 'ssh.exposure': 'INFO',
        'fw.ssh_rule_format': 'REVIEW', 'fw.ssh_rule': 'ERROR',
    }),
    ('report_ports_error.txt', {
        'fw.status': 'PASS', 'ssh.password_auth': 'PASS',
        'ssh.pubkey_auth': 'PASS', 'ssh.root_login': 'PASS',
        'collect.integrity': 'ERROR', 'fw.ssh_rule': 'PASS',
    }),
])
def test_analyzer(sample, expected, tmp_path):
    output = tmp_path / 'findings.jsonl'
    env = dict(os.environ, LSA_ALLOWED_SSH_SOURCES='203.0.113.45',
               LSA_SSH_PORT='22')
    subprocess.run([sys.executable, str(ROOT / 'analyzer.py'),
                    str(SAMPLES / sample), '--jsonl', str(output)],
                   env=env, check=True, capture_output=True, text=True)
    findings = [json.loads(line) for line in output.read_text().splitlines()]
    assert {f['check_id']: f['status'] for f in findings} == expected
    expected_keys = set(json.loads(EXAMPLES.read_text().splitlines()[0]))
    assert all(set(f) == expected_keys for f in findings)
    keys = [(f['scan_id'], f['check_id'], f['subject']) for f in findings]
    assert len(keys) == len(set(keys))
    assert all(isinstance(f['subject'], str) for f in findings)
    if sample == 'report_ports_error.txt':
        assert [f['subject'] for f in findings
                if f['check_id'] == 'collect.integrity'] == ['ss']
