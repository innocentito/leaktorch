"""
leaktorch/git_handler.py
Git repository operations and history scanning
"""

import os
import re
import tempfile
import shutil
from pathlib import Path
from typing import Callable, Generator, Optional, Set, Tuple
from datetime import datetime
from git import Repo, GitCommandError, Commit
from .exceptions import RepositoryError
from .logger import logger


class GitHandler:
    """Handles all git-related operations"""
    
    def __init__(self, repo_path: str, verbose: bool = False):
        self.repo_path = repo_path
        self.verbose = verbose
        self.repo: Optional[Repo] = None
        self.is_temp = False
        self.temp_dir = None
    
    def __enter__(self):
        """Context manager entry"""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup temp directories"""
        self.cleanup()
    
    def open_local_repo(self) -> bool:
        """
        Open a local git repository
        
        Raises:
            RepositoryError: If the path is not a git repository
        """
        try:
            self.repo = Repo(self.repo_path)
            return True
        except Exception as e:
            raise RepositoryError(f"Not a git repository: {self.repo_path} ({type(e).__name__})") from e
    
    def clone_remote_repo(self, repo_url: str, depth: Optional[int] = None) -> bool:
        """
        Clone a remote repository
        
        Args:
            repo_url: URL of the remote repository
            depth: Limit clone depth (1 for shallow clone)
        
        Returns:
            bool: True if successful
        """
        try:
            self.temp_dir = tempfile.mkdtemp(prefix='leaktorch_')
            self.is_temp = True
            
            logger.info(f"Cloning repository: {repo_url}")
            
            self.repo = Repo.clone_from(repo_url, self.temp_dir, depth=depth)
            self.repo_path = self.temp_dir
            
            logger.info("Repository cloned successfully")
            return True
            
        except GitCommandError as e:
            detail = (e.stderr or '').strip().splitlines()
            reason = detail[-1] if detail else str(e)
            raise RepositoryError(f"Could not clone {repo_url}: {reason}") from e
        except Exception as e:
            raise RepositoryError(f"Unexpected error cloning {repo_url}: {e}") from e
    
    def cleanup(self):
        """Remove temporary directory if created"""
        if self.is_temp and self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
                logger.debug(f"Cleaned up temporary directory: {self.temp_dir}")
            except Exception as e:
                logger.warning(f"Failed to clean up temporary directory {self.temp_dir}: {e}")
    
    def get_current_files(
        self,
        skip_dir: Optional[Callable[[str], bool]] = None
    ) -> Generator[Path, None, None]:
        """
        Generator that yields all files in the current working tree
        
        Args:
            skip_dir: Returns True for repo-relative directory paths that should
                not be descended into. .git and virtualenvs are always skipped.
        
        Yields:
            Path: File paths in the repository
        """
        if not self.repo:
            return
        
        for root, dirs, files in os.walk(self.repo_path):
            # Pruning dirs in place keeps os.walk out of node_modules, venvs etc.
            kept = []
            for d in dirs:
                dir_path = Path(root) / d
                if d == '.git' or (dir_path / 'pyvenv.cfg').exists():
                    continue
                if skip_dir and skip_dir(self.get_relative_path(dir_path)):
                    continue
                kept.append(d)
            dirs[:] = kept

            for file in files:
                file_path = Path(root) / file
                yield file_path
    
    def get_file_content(self, file_path: Path) -> Optional[str]:
        """
        Read content of a file
        
        Args:
            file_path: Path to the file
        
        Returns:
            str: File content or None if error
        """
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception as e:
            logger.warning(f"Error reading {file_path}: {e}")
            return None
    
    def iter_commits(
        self,
        max_count: Optional[int] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        branch: Optional[str] = None,
        reverse: bool = False
    ) -> Generator[Commit, None, None]:
        """
        Generator that yields commits in the repository
        
        Args:
            max_count: Maximum number of commits to return
            since: Only commits after this date (ISO format: '2024-01-01' or datetime)
            until: Only commits before this date (ISO format: '2024-12-31' or datetime)
            branch: Specific branch to scan (default: current branch)
            reverse: Oldest commit first
        
        Yields:
            Commit: Git commit objects
        """
        if not self.repo:
            return
        
        if not self.repo.head.is_valid():
            logger.debug("Repository has no commits, skipping history")
            return
        
        try:
            kwargs = {}
            
            if max_count:
                kwargs['max_count'] = max_count
            
            if since:
                if isinstance(since, str):
                    since = datetime.fromisoformat(since)
                kwargs['since'] = since
            
            if until:
                if isinstance(until, str):
                    until = datetime.fromisoformat(until)
                kwargs['until'] = until
            
            if branch:
                kwargs['rev'] = branch
            
            if reverse:
                kwargs['reverse'] = True
            
            for commit in self.repo.iter_commits(**kwargs):
                yield commit
                
        except Exception as e:
            # Not fatal, but the history scan is incomplete: always visible
            logger.warning(f"Error iterating commits, history scan incomplete: {e}")
    
    def get_commit_files(
        self,
        commit: Commit,
        seen_blobs: Optional[Set[str]] = None,
        skip_path: Optional[Callable[[str], bool]] = None,
        max_size: Optional[int] = None
    ) -> Generator[Tuple[str, str], None, None]:
        """
        Generator that yields files and their content from a commit
        
        Args:
            commit: Git commit object
            seen_blobs: Blob SHAs already scanned; matching blobs are skipped and
                new ones are added. Shared across commits, this scans every
                distinct file content once instead of once per commit.
            skip_path: Returns True for paths that should not be read
            max_size: Skip blobs larger than this many bytes
        
        Yields:
            Tuple[str, str]: (file_path, file_content)
        """
        try:
            for item in commit.tree.traverse():
                if item.type != 'blob':
                    continue
                if seen_blobs is not None:
                    if item.hexsha in seen_blobs:
                        continue
                    seen_blobs.add(item.hexsha)
                if skip_path and skip_path(item.path):
                    continue
                if max_size is not None and item.size > max_size:
                    continue
                try:
                    data = item.data_stream.read()
                except Exception as e:
                    logger.debug(f"Could not read {item.path} in {commit.hexsha[:8]}: {e}")
                    continue
                if b'\x00' in data[:8192]:  # binary
                    continue
                yield (item.path, data.decode('utf-8', errors='ignore'))
        except Exception as e:
            logger.warning(f"Error reading commit {commit.hexsha[:8]}, skipped: {e}")
    
    def get_commit_count(self) -> int:
        """Get total number of commits in repository"""
        if not self.repo:
            return 0
        
        try:
            return sum(1 for _ in self.repo.iter_commits())
        except Exception:
            return 0
    
    def get_relative_path(self, file_path: Path) -> str:
        """
        Get relative path from repository root
        
        Args:
            file_path: Absolute file path
        
        Returns:
            str: Relative path from repo root
        """
        try:
            return str(file_path.relative_to(self.repo_path))
        except ValueError:
            return str(file_path)
    
    def is_valid_repo(self) -> bool:
        """Check if the opened repository is valid"""
        return self.repo is not None and not self.repo.bare
    
    def get_branches(self) -> list:
        """Get list of all branches in repository"""
        if not self.repo:
            return []
        
        try:
            return [branch.name for branch in self.repo.branches]
        except Exception:
            return []
    
    def get_current_branch(self) -> Optional[str]:
        """Get name of current branch"""
        if not self.repo:
            return None
        
        try:
            return self.repo.active_branch.name
        except Exception:
            return None
    
    # scp-like syntax: user@host:path (but not a URL with "://")
    _SCP_LIKE_RE = re.compile(r'^[\w.-]+@[\w.-]+:(?!//)')
    _REMOTE_SCHEMES = ('http://', 'https://', 'ssh://', 'git://', 'file://', 'git+ssh://', 'ssh+git://')

    @staticmethod
    def is_remote_url(path: str) -> bool:
        """
        Check if a path is a remote URL
        
        Args:
            path: Path or URL to check
        
        Returns:
            bool: True if it's a remote URL (an existing local path never is)
        """
        if os.path.exists(path):
            return False
        return (
            path.lower().startswith(GitHandler._REMOTE_SCHEMES) or
            bool(GitHandler._SCP_LIKE_RE.match(path))
        )
