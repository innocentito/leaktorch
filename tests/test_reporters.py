import csv
import io
import json

import pytest

from leaktorch import Finding, ReporterFactory

import fakes


@pytest.fixture
def findings():
    return [
        Finding(
            secret_type='AWS Access Key', matched_string=fakes.AWS_KEY,
            line_content=f'    AWS = "{fakes.AWS_KEY}"  # "quoted", comma\n',
            line_number=2, file_path='app.py', severity='CRITICAL',
        ),
        Finding(
            secret_type='GitHub Personal Access Token', matched_string=fakes.GITHUB_PAT,
            line_content=f'token = {fakes.GITHUB_PAT}', line_number=7,
            file_path='ci/deploy.sh', severity='CRITICAL', commit_hash='a' * 40,
        ),
    ]


@pytest.fixture
def stats(findings):
    return {
        'files_scanned': 2, 'commits_scanned': 1, 'total_findings': len(findings),
        'severity_breakdown': {'CRITICAL': 2}, 'has_gitignore': True,
        'findings_not_in_gitignore': 2, 'findings_in_gitignore': 0,
        'ignored_findings': 0, 'whitelisted_findings': 0, 'false_positives_filtered': 0,
    }


SECRETS = (fakes.AWS_KEY, fakes.GITHUB_PAT)


@pytest.mark.parametrize('fmt', ['json', 'markdown', 'csv', 'summary'])
def test_file_reports_never_contain_secrets_when_masked(fmt, findings, stats, tmp_path):
    out = tmp_path / f'report.{fmt}'
    ReporterFactory.create(fmt).save(findings, stats, str(out))
    text = out.read_text(encoding='utf-8')
    assert not any(secret in text for secret in SECRETS)


@pytest.mark.parametrize('fmt', ['json', 'markdown', 'csv'])
def test_file_reports_show_secrets_when_unmasked(fmt, findings, stats):
    text = ReporterFactory.create(fmt, mask_secrets=False).report(findings, stats)
    assert all(secret in text for secret in SECRETS)


def test_console_report_masks_secrets(findings, stats, capsys):
    ReporterFactory.create('console', show_banner=False).report(findings, stats)
    out = capsys.readouterr().out
    assert not any(secret in out for secret in SECRETS)
    assert 'AKI' in out  # masked form keeps a recognizable prefix


def test_json_masks_line_content(findings, stats):
    data = json.loads(ReporterFactory.create('json').report(findings, stats))
    first = data['findings'][0]
    assert first['content'] == 'AWS = "AKI**************4TV"  # "quoted", comma'
    assert first['matched'] == 'AKI**************4TV'


def test_csv_is_valid_with_quotes_and_commas(findings, stats):
    rows = list(csv.reader(io.StringIO(ReporterFactory.create('csv').report(findings, stats))))
    assert rows[0] == ['Severity', 'Type', 'File', 'Line', 'Commit', 'Entropy', 'Match', 'Content']
    assert len(rows) == 3
    assert rows[1][7] == 'AWS = "AKI**************4TV"  # "quoted", comma'
    assert rows[2][4] == 'a' * 8


def test_markdown_is_utf8_on_disk(stats, tmp_path):
    out = tmp_path / 'r.md'
    ReporterFactory.create('markdown').save([], stats, str(out))
    assert '✓' in out.read_text(encoding='utf-8')


def test_unknown_reporter():
    with pytest.raises(ValueError):
        ReporterFactory.create('xml')
