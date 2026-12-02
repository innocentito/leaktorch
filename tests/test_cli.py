import sys

import pytest

from leaktorch import cli
from leaktorch.git_handler import GitHandler

import fakes


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, 'argv', ['leaktorch', '--no-banner', *args])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    return exc.value.code


@pytest.fixture
def leaky_repo(repo):
    repo.write('app.py', f'AWS = "{fakes.AWS_KEY}"\npassword = "{fakes.LOGIN_VALUE}"\n')
    repo.commit()
    return repo


def test_exit_codes(monkeypatch, tmp_path, repo, leaky_repo):
    assert run_cli(monkeypatch, str(leaky_repo.path)) == 1
    assert run_cli(monkeypatch, str(tmp_path / 'missing')) == 2
    not_a_repo = tmp_path / 'plain'
    not_a_repo.mkdir()
    assert run_cli(monkeypatch, str(not_a_repo)) == 2


def test_clean_repo_exits_zero(monkeypatch, make_repo):
    clean = make_repo('clean')
    clean.write('a.py', 'print("hi")\n')
    clean.commit()
    assert run_cli(monkeypatch, str(clean.path)) == 0


def test_fail_on(monkeypatch, leaky_repo):
    path = str(leaky_repo.path)
    assert run_cli(monkeypatch, path, '--severity', 'MEDIUM', '--fail-on', 'HIGH') == 0
    assert run_cli(monkeypatch, path, '--fail-on', 'CRITICAL') == 1


def test_invalid_whitelist_exits_two(monkeypatch, tmp_path, leaky_repo):
    bad = tmp_path / 'ignore'
    bad.write_text('fiel: app.py\n')
    assert run_cli(monkeypatch, str(leaky_repo.path), '--whitelist', str(bad)) == 2


@pytest.mark.parametrize('fmt', ['json', 'markdown', 'csv', 'summary'])
def test_every_export_format_works(monkeypatch, tmp_path, leaky_repo, fmt):
    out = tmp_path / f'report.{fmt}'
    assert run_cli(monkeypatch, str(leaky_repo.path), '-q', '-o', str(out), '--format', fmt) == 1
    assert out.exists() and fakes.AWS_KEY not in out.read_text(encoding='utf-8')


def test_banner_printed_once(monkeypatch, capsys, leaky_repo):
    monkeypatch.setattr(sys, 'argv', ['leaktorch', str(leaky_repo.path)])
    with pytest.raises(SystemExit):
        cli.main()
    assert capsys.readouterr().out.count('LEAKTORCH') == 1


@pytest.mark.parametrize('target, remote', [
    ('https://github.com/a/b', True),
    ('git@github.com:a/b.git', True),
    ('deploy@git.example.com:repo.git', True),
    ('git://host/repo', True),
    ('ssh://git@host/repo', True),
    ('file:///srv/repo.git', True),
    ('HTTPS://GitHub.com/a/b', True),
    ('.', False),
    ('C:\\repo', False),
    ('user@host', False),
    ('./foo:bar', False),
])
def test_is_remote_url(target, remote):
    assert GitHandler.is_remote_url(target) is remote
