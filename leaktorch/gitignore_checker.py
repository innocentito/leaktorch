"""
leaktorch/gitignore_checker.py
Check which files git ignores
"""

import subprocess
from pathlib import Path
from typing import Dict, Iterable, List

from .logger import logger


class GitIgnoreChecker:
    """
    Check if files are ignored by git

    Delegates to ``git check-ignore`` so the result matches git exactly:
    nested .gitignore files, .git/info/exclude, the global excludes file,
    anchored patterns, negations and directory rules. Files that match an
    ignore pattern but are tracked anyway count as NOT ignored, because they
    are committed and therefore not protected.
    """

    def __init__(self, repo_path: str):
        """
        Initialize GitIgnore checker

        Args:
            repo_path: Path to the repository root
        """
        self.repo_path = Path(repo_path)
        self.patterns: List[str] = []
        self.has_gitignore = False
        self._cache: Dict[str, bool] = {}
        self._load_gitignore()

    def _load_gitignore(self):
        """Read the root .gitignore (for status output only, matching is done by git)"""
        gitignore_path = self.repo_path / '.gitignore'

        if not gitignore_path.exists():
            return

        self.has_gitignore = True

        try:
            with open(gitignore_path, 'r', encoding='utf-8') as f:
                self.patterns = [
                    line.strip() for line in f
                    if line.strip() and not line.strip().startswith('#')
                ]
        except OSError as e:
            logger.warning(f"Could not read .gitignore: {e}")

    def _normalize(self, file_path: str) -> str:
        """Make a path repo-relative with forward slashes"""
        path = Path(file_path)
        if path.is_absolute():
            try:
                path = path.relative_to(self.repo_path)
            except ValueError:
                pass
        return path.as_posix()

    def check_many(self, file_paths: Iterable[str]) -> None:
        """
        Look up many paths with a single git call and cache the results

        Args:
            file_paths: Paths relative to the repo root (or absolute inside it)
        """
        paths = [p for p in (self._normalize(fp) for fp in file_paths) if p not in self._cache]
        if not paths:
            return

        ignored = self._run_check_ignore(paths)
        for path in paths:
            self._cache[path] = path in ignored

    def _run_check_ignore(self, paths: List[str]) -> set:
        """Return the subset of paths git ignores"""
        try:
            result = subprocess.run(
                ['git', 'check-ignore', '--stdin', '-z'],
                cwd=self.repo_path,
                input='\0'.join(paths).encode('utf-8'),
                capture_output=True,
                check=False,
            )
        except OSError as e:
            logger.warning(f"Could not run git check-ignore: {e}")
            return set()

        # 0: some paths ignored, 1: none ignored, anything else: error
        if result.returncode not in (0, 1):
            logger.warning(f"git check-ignore failed: {result.stderr.decode('utf-8', 'replace').strip()}")
            return set()

        return {p for p in result.stdout.decode('utf-8', 'replace').split('\0') if p}

    def is_ignored(self, file_path: str) -> bool:
        """
        Check if git ignores a file

        Args:
            file_path: Path to check (relative to repo root)

        Returns:
            bool: True if the file is ignored (and not tracked)
        """
        path = self._normalize(file_path)
        if path not in self._cache:
            self.check_many([path])
        return self._cache[path]

    def get_ignore_status(self) -> dict:
        """
        Get information about .gitignore status

        Returns:
            dict: Status information
        """
        return {
            'has_gitignore': self.has_gitignore,
            'pattern_count': len(self.patterns),
            'gitignore_path': str(self.repo_path / '.gitignore')
        }
