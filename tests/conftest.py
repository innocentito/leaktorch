import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch, tmp_path_factory):
    """Keep the developer's git config (signing, global excludes) out of tests"""
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', os.devnull)
    monkeypatch.setenv('GIT_CONFIG_NOSYSTEM', '1')
    for var in ('GIT_AUTHOR_NAME', 'GIT_COMMITTER_NAME'):
        monkeypatch.setenv(var, 'Test')
    for var in ('GIT_AUTHOR_EMAIL', 'GIT_COMMITTER_EMAIL'):
        monkeypatch.setenv(var, 'test@example.com')


class GitRepo:
    """Small helper to build throwaway repositories"""

    def __init__(self, path: Path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)
        self.git('init', '-q')

    def git(self, *args: str) -> str:
        result = subprocess.run(
            ['git', *args], cwd=self.path, check=True, capture_output=True, text=True
        )
        return result.stdout.strip()

    def write(self, rel_path: str, content: str) -> Path:
        path = self.path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return path

    def commit(self, message: str = 'commit') -> str:
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', message)
        return self.git('rev-parse', 'HEAD')


@pytest.fixture
def repo(tmp_path):
    return GitRepo(tmp_path / 'repo')


@pytest.fixture
def make_repo(tmp_path):
    def _make(name: str = 'repo') -> GitRepo:
        path = tmp_path / name
        path.mkdir()
        return GitRepo(path)
    return _make
