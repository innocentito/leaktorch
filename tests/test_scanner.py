import pytest

from leaktorch import ConfigError, RepositoryError, SecretScanner

import fakes


def test_not_a_repository_raises(tmp_path):
    with pytest.raises(RepositoryError):
        SecretScanner().scan_repository(str(tmp_path))


def test_empty_repository(repo):
    assert SecretScanner().scan_repository(str(repo.path)) == []


def test_history_finding_attributed_to_introducing_commit(repo):
    repo.write('a.txt', 'a')
    repo.commit('c1')
    repo.write('leak.py', f'TOKEN = "{fakes.GITHUB_PAT}"\n')
    introduced = repo.commit('introduce')
    for i in range(5):
        repo.write('a.txt', str(i))
        repo.commit(f'later {i}')
    (repo.path / 'leak.py').unlink()
    repo.commit('remove')

    scanner = SecretScanner()
    findings = scanner.scan_repository(str(repo.path))
    assert len(findings) == 1
    assert findings[0].commit_hash == introduced
    assert scanner.commits_scanned == 8


def test_history_skips_large_and_binary_blobs(repo):
    repo.write('big.py', f'K = "{fakes.AWS_KEY}"\n' + 'x' * 2000)
    (repo.path / 'bin.dat').write_bytes(b'\x00\x01' + f'K = "{fakes.AWS_KEY}"'.encode())
    repo.commit()
    (repo.path / 'big.py').unlink()
    (repo.path / 'bin.dat').unlink()
    repo.commit('remove')

    assert SecretScanner(max_file_size=1000).scan_repository(str(repo.path)) == []


def test_current_files_use_relative_paths_and_skip_dirs(repo):
    repo.write('src/app.py', f'K = "{fakes.AWS_KEY}"\n')
    repo.write('node_modules/x/i.js', f'K = "{fakes.AWS_KEY}"\n')
    repo.write('custom-venv/pyvenv.cfg', 'home = /usr/bin\n')
    repo.write('custom-venv/lib/leak.py', f'K = "{fakes.AWS_KEY}"\n')

    findings = SecretScanner(scan_history=False).scan_repository(str(repo.path))
    assert [f.file_path for f in findings] == ['src/app.py']


def test_gitignored_findings_hidden_by_default(repo):
    repo.write('.gitignore', '.env\n')
    repo.write('.env', f'AWS = "{fakes.AWS_KEY}"\n')
    repo.commit()

    hidden = SecretScanner(scan_history=False)
    assert hidden.scan_repository(str(repo.path)) == []
    assert hidden.ignored_findings == 1

    shown = SecretScanner(scan_history=False, ignore_gitignored=False).scan_repository(str(repo.path))
    assert len(shown) == 1 and shown[0].is_in_gitignore


def test_repo_whitelist_with_globs(repo, tmp_path, monkeypatch):
    repo.write('tests/fixtures/keys.py', f'api_key = "{fakes.RANDOM_ALNUM}"\n')
    repo.write('src/app.py', f'a = 1\nAWS = "{fakes.AWS_KEY}"\n')
    repo.write('.leaktorch-ignore', (
        '# fixtures\ntype: Generic API Key\nfile: tests/fixtures/*.py\n'
        '---\nfile: src/app.py\nline: 2\n'
    ))
    monkeypatch.chdir(tmp_path)  # the whitelist is found relative to the repo, not the cwd

    scanner = SecretScanner(scan_history=False)
    assert scanner.scan_repository(str(repo.path)) == []
    assert scanner.whitelisted_findings == 2


@pytest.mark.parametrize('content, message', [
    ('fiel: app.py\n', "unknown key 'fiel'"),
    ('line: two\n', 'line must be a number'),
    ('just text\n', "expected 'key: value'"),
])
def test_invalid_whitelist_is_an_error(tmp_path, content, message):
    path = tmp_path / 'ignore'
    path.write_text(content)
    with pytest.raises(ConfigError, match=message):
        SecretScanner(whitelist_file=str(path))


def test_missing_whitelist_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        SecretScanner(whitelist_file=str(tmp_path / 'missing'))


def test_statistics_for_filtered_findings(repo):
    repo.write('a.py', f'AWS = "{fakes.AWS_KEY}"\npassword = "{fakes.LOGIN_VALUE}"\n')
    scanner = SecretScanner(scan_history=False)
    scanner.scan_repository(str(repo.path))
    stats = scanner.get_statistics(scanner.get_findings_by_severity('MEDIUM'))
    assert stats['total_findings'] == 1
    assert stats['severity_breakdown'] == {'MEDIUM': 1}
