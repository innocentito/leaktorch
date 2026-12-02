"""
leaktorch/scanner.py
Core scanning engine for detecting secrets
"""

import re
import os
import fnmatch
from typing import Dict, List, Set, Optional
from pathlib import Path

from .patterns import PatternRegistry, FileFilter
from .finding import Finding
from .git_handler import GitHandler
from .gitignore_checker import GitIgnoreChecker
from .utils import is_binary_file
from .logger import logger
from .exceptions import ConfigError, RepositoryError


class SecretScanner:
    """Main scanner for detecting secrets in code"""
    
    # Loaded from the repository root when no whitelist file is given
    WHITELIST_FILENAME = '.leaktorch-ignore'
    WHITELIST_KEYS = ('type', 'file', 'line', 'match')
    
    COMMON_FALSE_POSITIVES = {
        'AWS Access Key': ['AKIAIOSFODNN7EXAMPLE', 'AKIA0000000000000000', 'AKIAIOSFODNN7EXAMPLE1', 'AKIDEXAMPLE'],
        'GitHub Personal Access Token': ['ghp_1234567890123456789012345678901234', 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'],
        'JWT Token': ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'],
        'Generic API Key': ['your_api_key_here', 'YOUR_API_KEY', 'api_key_here', 'xxxxxxxxxxxxxxxxxxxxxxxxxxxx'],
        'Generic Secret': ['your_secret_here', 'YOUR_SECRET', 'secret_here'],
        'Generic Token': ['your_token_here', 'YOUR_TOKEN'],
        'Password in Code': ['changeme', 'Password123', 'your_password'],
    }
    
    # Practically never part of a real random token: checked as substrings everywhere
    PLACEHOLDER_WORDS = ('example', 'placeholder', 'dummy', 'sample', 'changeme', 'your_', 'redacted')
    # Ambiguous words: only whole words and only in free-form values (patterns with a
    # "secret" group). Otherwise e.g. every real sk_test_ Stripe key would be dropped
    PLACEHOLDER_WORDS_RE = re.compile(r'(?<![a-z])(test|fake|mock|insert|replace|todo|none|null)(?![a-z])')
    # Values that reference a secret instead of containing it ($VAR, ${VAR}, %VAR%,
    # {{ var }}, <password>, os.getenv(...), settings.db.password)
    REFERENCE_RE = re.compile(r'^[$%{<]|\(|^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$')
    REPEATED_CHAR_RE = re.compile(r'(.)\1{4,}')
    
    def __init__(
        self,
        pattern_registry: Optional[PatternRegistry] = None,
        entropy_threshold: Optional[float] = None,
        scan_history: bool = True,
        verbose: bool = False,
        ignore_gitignored: bool = True,
        max_file_size: int = 1048576,
        whitelist_file: Optional[str] = None
    ):
        """
        Initialize the scanner
        
        Args:
            pattern_registry: Custom pattern registry (uses default if None)
            entropy_threshold: Overrides the min_entropy of every pattern that
                checks entropy (None: use each pattern's own min_entropy)
            scan_history: Whether to scan git history
            verbose: Enable verbose output
            ignore_gitignored: Whether to ignore files that are in .gitignore
            max_file_size: Maximum file size to scan in bytes
            whitelist_file: Path to whitelist file. If None, a .leaktorch-ignore
                in the root of a scanned local repository is used.
        
        Raises:
            ConfigError: If the whitelist file is missing or invalid
        """
        self.pattern_registry = pattern_registry or PatternRegistry()
        self.entropy_threshold = entropy_threshold
        self.scan_history = scan_history
        self.verbose = verbose
        self.ignore_gitignored = ignore_gitignored
        self.max_file_size = max_file_size
        
        self.gitignore_checker: Optional[GitIgnoreChecker] = None
        self.whitelist_file = whitelist_file
        self._explicit_whitelist: List[Dict] = (
            self._load_whitelist(whitelist_file) if whitelist_file else []
        )
        self.whitelist_entries: List[Dict] = list(self._explicit_whitelist)
        
        self.files_scanned = 0
        self.commits_scanned = 0
        self.findings: List[Finding] = []
        self._seen_findings: Set[Finding] = set()
        self.ignored_findings = 0
        self.whitelisted_findings = 0
        self.false_positives = 0
    
    def _load_whitelist(self, whitelist_file: str) -> List[Dict]:
        """
        Load whitelist entries from file
        
        Entries are separated by "---"; each has "key: value" lines with the
        keys type, file (glob allowed), line and match (the secret value).
        A finding is whitelisted if it matches every key of one entry.
        
        Raises:
            ConfigError: If the file cannot be read or an entry is invalid
        """
        try:
            with open(whitelist_file, 'r', encoding='utf-8') as f:
                content = f.read()
        except OSError as e:
            raise ConfigError(f"Could not read whitelist {whitelist_file}: {e}") from e
        
        entries = []
        for number, entry_text in enumerate(content.split('---'), 1):
            entry_data = {}
            for line in entry_text.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if ':' not in line:
                    raise ConfigError(f"{whitelist_file}, entry {number}: expected 'key: value', got {line!r}")
                key, value = (part.strip() for part in line.split(':', 1))
                if key not in self.WHITELIST_KEYS:
                    # An entry with only unknown keys would match every finding
                    raise ConfigError(
                        f"{whitelist_file}, entry {number}: unknown key {key!r} "
                        f"(allowed: {', '.join(self.WHITELIST_KEYS)})"
                    )
                if key == 'line':
                    if not value.isdigit():
                        raise ConfigError(f"{whitelist_file}, entry {number}: line must be a number, got {value!r}")
                    value = int(value)
                entry_data[key] = value
            
            if entry_data:
                entries.append(entry_data)
        
        logger.debug(f"Loaded {len(entries)} whitelist entries from {whitelist_file}")
        return entries
    
    def _is_whitelisted(self, finding: Finding) -> bool:
        """Check if finding matches every key of any whitelist entry"""
        for entry in self.whitelist_entries:
            if 'type' in entry and entry['type'] != finding.secret_type:
                continue
            if 'file' in entry and not fnmatch.fnmatchcase(finding.file_path, entry['file']):
                continue
            if 'line' in entry and entry['line'] != finding.line_number:
                continue
            if 'match' in entry and entry['match'] != finding.matched_string:
                continue
            return True
        
        return False
    
    def _is_false_positive(self, secret_type: str, matched_string: str, free_form: bool = False) -> bool:
        """
        Check if matched string is a known false positive

        Args:
            secret_type: Pattern name
            matched_string: The secret value
            free_form: True for values of key = value style patterns, where
                placeholders and references are much more common
        """
        if matched_string in self.COMMON_FALSE_POSITIVES.get(secret_type, ()):
            return True
        
        matched_lower = matched_string.lower()
        if any(word in matched_lower for word in self.PLACEHOLDER_WORDS):
            return True
        
        # Low variety (aaaa..., xxxx..., 0000...) is a placeholder, not a secret
        if len(set(matched_string)) <= 3 or self.REPEATED_CHAR_RE.search(matched_string):
            return True
        
        if free_form:
            if self.PLACEHOLDER_WORDS_RE.search(matched_lower):
                return True
            if self.REFERENCE_RE.search(matched_string):
                return True
        
        return False
    
    def _is_in_comment(self, line: str, file_path: str) -> bool:
        """Check if line is in a comment"""
        line_stripped = line.strip()
        file_ext = Path(file_path).suffix.lower()
        
        if file_ext == '.py':
            return line_stripped.startswith('#')
        elif file_ext in ['.js', '.ts', '.tsx', '.jsx', '.java', '.c', '.cpp', '.h', '.hpp', '.go', '.rs', '.swift', '.kt']:
            return line_stripped.startswith('//')
        elif file_ext in ['.html', '.xml', '.vue']:
            return '<!--' in line_stripped
        elif file_ext in ['.css', '.scss', '.sass']:
            return line_stripped.startswith('/*')
        elif file_ext == '.rb':
            return line_stripped.startswith('#')
        elif file_ext in ['.sh', '.bash', '.zsh']:
            return line_stripped.startswith('#')
        elif file_ext in ['.yaml', '.yml']:
            return line_stripped.startswith('#')
        
        return False
    
    TEST_DIRS = frozenset({
        'test', 'tests', 'testing', '__tests__', 'spec', 'specs',
        'fixtures', '__fixtures__', 'testdata', '__mocks__'
    })
    TEST_FILE_RE = re.compile(r'^(test_.*|.*_test\.\w+|.*\.(test|spec)\.\w+|.*_spec\.\w+|conftest\.py)$')

    def _is_test_file(self, file_path: str) -> bool:
        """Check if file is a test file (by directory or file name, not substring)"""
        parts = file_path.replace('\\', '/').lower().split('/')
        if any(part in self.TEST_DIRS for part in parts[:-1]):
            return True
        return bool(self.TEST_FILE_RE.match(parts[-1]))
    
    def _adjust_severity(self, severity: str, context: dict, pattern_config) -> str:
        """Adjust severity based on context"""
        if not pattern_config:
            return severity
            
        severity_map = {
            'CRITICAL': 'HIGH',
            'HIGH': 'MEDIUM',
            'MEDIUM': 'LOW',
            'LOW': 'LOW'
        }
        
        if context.get('in_comment') and pattern_config.reduce_severity_if_in_comment:
            return severity_map.get(severity, severity)
        
        if context.get('is_test_file') and pattern_config.reduce_severity_if_in_test:
            return severity_map.get(severity, severity)
        
        return severity
    
    def scan_content(
        self,
        content: str,
        file_path: str,
        commit_hash: Optional[str] = None
    ) -> List[Finding]:
        """
        Scan content for secrets
        
        Args:
            content: File content to scan
            file_path: Path to the file
            commit_hash: Git commit hash (if scanning history)
        
        Returns:
            List of findings
        """
        findings = []
        
        # Pre-filter on the whole content: one C-level search per pattern is far
        # cheaper than one per line, and most files match no pattern at all.
        # A match within a line is always a match within the content, so this
        # never drops findings.
        active_patterns = [
            (name, compiled, self.pattern_registry.get_pattern(name), 'secret' in compiled.groupindex)
            for name, compiled in self.pattern_registry.get_compiled_patterns().items()
            if compiled.search(content)
        ]
        if not active_patterns:
            return findings
        
        lines = content.split('\n')
        
        is_in_gitignore = False
        if commit_hash is None and self.gitignore_checker:
            is_in_gitignore = self.gitignore_checker.is_ignored(file_path)
        
        is_test = self._is_test_file(file_path)
        
        for line_num, line in enumerate(lines, 1):
            if not line.strip():
                continue
            
            context = None  # computed on the first match only
            
            for pattern_name, compiled_pattern, pattern_config, has_secret_group in active_patterns:
                for match in compiled_pattern.finditer(line):
                    matched_text = match.group('secret') if has_secret_group else match.group(0)
                    
                    if self._is_false_positive(pattern_name, matched_text, free_form=has_secret_group):
                        self.false_positives += 1
                        continue
                    
                    if not self._passes_entropy_check(matched_text, pattern_config):
                        continue
                    
                    if context is None:
                        context = {
                            'in_comment': self._is_in_comment(line, file_path),
                            'is_test_file': is_test
                        }
                    severity = self._adjust_severity(pattern_config.severity, context, pattern_config)
                    
                    finding = Finding(
                        secret_type=pattern_name,
                        matched_string=matched_text,
                        line_content=line,
                        line_number=line_num,
                        file_path=file_path,
                        severity=severity,
                        commit_hash=commit_hash,
                        is_in_gitignore=is_in_gitignore
                    )
                    
                    if self._is_whitelisted(finding):
                        logger.debug(f"Whitelisted: {pattern_name} in {file_path}:{line_num}")
                        self.whitelisted_findings += 1
                        continue
                    
                    if is_in_gitignore and self.ignore_gitignored:
                        logger.debug(f"Ignoring secret in .gitignore file: {file_path}")
                        self.ignored_findings += 1
                        continue
                    
                    if finding not in self._seen_findings:
                        self._seen_findings.add(finding)
                        findings.append(finding)
        
        return findings
    
    # Hex has 4 bits per character instead of ~6 for alphanumerics, so random
    # hex values have lower Shannon entropy and get a lower threshold
    _HEX_CHARS = frozenset('0123456789abcdefABCDEF')
    HEX_ENTROPY_DISCOUNT = 0.5

    def _passes_entropy_check(self, secret: str, pattern_config) -> bool:
        """Check if a secret is random enough for patterns with min_entropy"""
        if pattern_config.min_entropy is None:
            return True
        
        threshold = self.entropy_threshold if self.entropy_threshold is not None else pattern_config.min_entropy
        if set(secret) <= self._HEX_CHARS:
            threshold -= self.HEX_ENTROPY_DISCOUNT
        
        return Finding.calculate_entropy(secret) >= threshold
    
    def scan_file(
        self,
        file_path: Path,
        commit_hash: Optional[str] = None,
        rel_path: Optional[str] = None
    ) -> List[Finding]:
        """
        Scan a single file

        Args:
            file_path: Path to the file
            commit_hash: Git commit hash (if scanning history)
            rel_path: Repo-relative path used for filtering and reporting

        Returns:
            List of findings
        """
        display_path = rel_path or str(file_path)

        if FileFilter.should_skip(display_path):
            return []
        
        try:
            file_size = os.path.getsize(file_path)
            if file_size > self.max_file_size:
                logger.debug(f"Skipping large file: {display_path} ({file_size} bytes)")
                return []
        except OSError:
            return []
        
        if is_binary_file(str(file_path)):
            logger.debug(f"Skipping binary file: {display_path}")
            return []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            self.files_scanned += 1
            findings = self.scan_content(content, display_path, commit_hash)
            self.findings.extend(findings)
            
            return findings
            
        except Exception as e:
            logger.warning(f"Error scanning {display_path}: {e}")
            return []
    
    def scan_repository(self, repo_path: str, is_remote: bool = False) -> List[Finding]:
        """
        Scan a git repository
        
        Args:
            repo_path: Path to repository or URL
            is_remote: Whether the repository is remote
        
        Returns:
            List of all findings
        
        Raises:
            RepositoryError: If the repository cannot be opened or cloned
        """
        with GitHandler(repo_path, self.verbose) as git_handler:
            # Both raise RepositoryError: never report "no secrets" for
            # something that was not scanned
            if is_remote:
                depth = None if self.scan_history else 1
                git_handler.clone_remote_repo(repo_path, depth)
            else:
                git_handler.open_local_repo()
            
            if not git_handler.is_valid_repo():
                raise RepositoryError(f"Bare or invalid repository: {repo_path}")
            
            self.whitelist_entries = list(self._explicit_whitelist)
            if self.whitelist_file is None and not is_remote:
                # Not for remote repos: a third-party repo must not be able
                # to whitelist its own secrets
                repo_whitelist = Path(git_handler.repo_path) / self.WHITELIST_FILENAME
                if repo_whitelist.is_file():
                    self.whitelist_entries = self._load_whitelist(str(repo_whitelist))
            
            if not is_remote:
                self.gitignore_checker = GitIgnoreChecker(git_handler.repo_path)
                
                status = self.gitignore_checker.get_ignore_status()
                if status['has_gitignore']:
                    logger.info(f"Found .gitignore with {status['pattern_count']} patterns")
                else:
                    logger.info("No .gitignore found - all secrets will be reported")
            
            logger.info("Scanning current files...")
            
            current_files = [
                (file_path, git_handler.get_relative_path(file_path))
                for file_path in git_handler.get_current_files(skip_dir=FileFilter.is_skipped_dir)
            ]
            if self.gitignore_checker:
                # One git call for all files instead of one per file
                self.gitignore_checker.check_many(rel_path for _, rel_path in current_files)
            
            for file_path, rel_path in current_files:
                self.scan_file(file_path, rel_path=rel_path)
            
            if self.scan_history:
                logger.info("Scanning git history...")
                
                # Oldest first: with the blob cache, a secret is attributed to the
                # commit that introduced it
                seen_blobs: Set[str] = set()
                for commit in git_handler.iter_commits(reverse=True):
                    self.commits_scanned += 1
                    
                    if self.commits_scanned % 100 == 0:
                        logger.info(f"Scanned {self.commits_scanned} commits...")
                    
                    for file_path, content in git_handler.get_commit_files(
                        commit,
                        seen_blobs=seen_blobs,
                        skip_path=FileFilter.should_skip,
                        max_size=self.max_file_size
                    ):
                        findings = self.scan_content(
                            content,
                            file_path,
                            commit.hexsha
                        )
                        self.findings.extend(findings)
                
                logger.info(f"Scanned {self.commits_scanned} commits")
        
        return self.findings
    
    def get_findings_by_severity(self, severity: str) -> List[Finding]:
        """Get findings filtered by severity"""
        return [f for f in self.findings if f.severity == severity]
    
    def get_findings_by_file(self, file_path: str) -> List[Finding]:
        """Get findings for a specific file"""
        return [f for f in self.findings if f.file_path == file_path]
    
    def get_critical_findings(self) -> List[Finding]:
        """Get all critical findings"""
        return self.get_findings_by_severity('CRITICAL')
    
    def get_not_gitignored_findings(self) -> List[Finding]:
        """Get findings that are NOT in .gitignore (real problems)"""
        return [f for f in self.findings if not f.is_in_gitignore]
    
    def get_gitignored_findings(self) -> List[Finding]:
        """Get findings that ARE in .gitignore (less critical)"""
        return [f for f in self.findings if f.is_in_gitignore]
    
    def clear_findings(self):
        """Clear all findings and reset statistics"""
        self.findings.clear()
        self._seen_findings.clear()
        self.files_scanned = 0
        self.commits_scanned = 0
        self.ignored_findings = 0
        self.whitelisted_findings = 0
        self.false_positives = 0
    
    def get_statistics(self, findings: Optional[List[Finding]] = None) -> dict:
        """
        Get scanning statistics
        
        Args:
            findings: Subset to compute finding counts for (e.g. after a
                severity filter); defaults to all findings
        """
        if findings is None:
            findings = self.findings
        
        severity_counts = {}
        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
        
        has_gitignore = self.gitignore_checker.has_gitignore if self.gitignore_checker else False
        in_gitignore = sum(1 for f in findings if f.is_in_gitignore)
        not_in_gitignore = len(findings) - in_gitignore
        
        return {
            'files_scanned': self.files_scanned,
            'commits_scanned': self.commits_scanned,
            'total_findings': len(findings),
            'severity_breakdown': severity_counts,
            'has_gitignore': has_gitignore,
            'findings_not_in_gitignore': not_in_gitignore,
            'findings_in_gitignore': in_gitignore,
            'ignored_findings': self.ignored_findings,
            'whitelisted_findings': self.whitelisted_findings,
            'false_positives_filtered': self.false_positives
        }
