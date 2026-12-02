import sys
import argparse
import logging
from pathlib import Path

from leaktorch import (
    SecretScanner,
    PatternRegistry,
    GitHandler,
    ReporterFactory,
    LeakTorchError,
    setup_logger,
    __version__
)

SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

# Exit codes
EXIT_CLEAN = 0      # no findings at or above --fail-on
EXIT_FINDINGS = 1   # findings at or above --fail-on
EXIT_ERROR = 2      # scan could not run (bad path, clone failed, ...)


def create_parser() -> argparse.ArgumentParser:
    """Create and configure argument parser"""
    
    parser = argparse.ArgumentParser(
        prog='leaktorch',
        description='LeakTorch - Git Repository Secret Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan local repository
  leaktorch /path/to/repo
  
  # Scan remote repository
  leaktorch https://github.com/user/repo
  
  # Skip git history (faster scan)
  leaktorch /path/to/repo --no-history
  
  # Export to JSON
  leaktorch https://github.com/user/repo -o report.json
  
  # Export to Markdown
  leaktorch /path/to/repo -o report.md --format markdown
  
  # Verbose output with custom entropy threshold
  leaktorch /path/to/repo -v --entropy 4.0
  
  # Use whitelist file
  leaktorch /path/to/repo --whitelist .leaktorch-ignore
  
  # Include secrets in .gitignore files
  leaktorch /path/to/repo --include-gitignored
  
  # Show secrets unmasked (CAUTION!)
  leaktorch /path/to/repo --show-secrets
  
  # Only fail the build for HIGH and CRITICAL findings
  leaktorch /path/to/repo --fail-on HIGH
  
  # List all available patterns
  leaktorch --list-patterns

Exit codes:
  0  no findings (at or above --fail-on)
  1  findings (at or above --fail-on)
  2  error, nothing was scanned

For more information: https://github.com/innocentito/leaktorch
        """
    )
    
    parser.add_argument(
        'target',
        nargs='?',
        help='Local repository path or remote repository URL'
    )
    
    scan_group = parser.add_argument_group('Scanning Options')
    scan_group.add_argument(
        '--no-history',
        action='store_true',
        help='Skip git history scan (only scan current files)'
    )
    scan_group.add_argument(
        '--entropy',
        type=float,
        default=None,
        metavar='THRESHOLD',
        help='Entropy threshold for the secret value of generic patterns '
             '(default: per pattern, 3.5; hex values get 0.5 less)'
    )
    scan_group.add_argument(
        '--include-gitignored',
        action='store_true',
        help='Include secrets found in .gitignore files'
    )
    scan_group.add_argument(
        '--max-file-size',
        type=int,
        default=1048576,
        metavar='BYTES',
        help='Maximum file size to scan in bytes (default: 1MB)'
    )
    scan_group.add_argument(
        '--whitelist',
        metavar='FILE',
        help='Path to whitelist file (default: .leaktorch-ignore in the root '
             'of a local repository)'
    )
    
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '-o', '--output',
        metavar='FILE',
        help='Export findings to file'
    )
    output_group.add_argument(
        '--format',
        choices=['json', 'markdown', 'csv', 'summary'],
        default='json',
        help='Output format for file export (default: json)'
    )
    output_group.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    output_group.add_argument(
        '--no-banner',
        action='store_true',
        help='Hide the banner'
    )
    output_group.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Minimal output (only show summary)'
    )
    output_group.add_argument(
        '--show-secrets',
        action='store_true',
        help='Show full secrets (not masked) - USE WITH CAUTION'
    )
    
    pattern_group = parser.add_argument_group('Pattern Management')
    pattern_group.add_argument(
        '--list-patterns',
        action='store_true',
        help='List all available detection patterns'
    )
    pattern_group.add_argument(
        '--severity',
        choices=SEVERITIES,
        help='Only show findings of this severity level'
    )
    pattern_group.add_argument(
        '--fail-on',
        choices=SEVERITIES,
        default='LOW',
        metavar='SEVERITY',
        help='Exit with code 1 only for findings of this severity or higher '
             '(default: LOW, i.e. any finding)'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version=f'LeakTorch {__version__}'
    )
    
    return parser


def list_patterns(pattern_registry: PatternRegistry):
    """List all available patterns"""
    print("\nAvailable Detection Patterns:")
    print("=" * 70)
    
    patterns = pattern_registry.get_all_patterns()
    
    by_severity = {}
    for name, config in patterns.items():
        if config.severity not in by_severity:
            by_severity[config.severity] = []
        by_severity[config.severity].append((name, config))
    
    for severity in SEVERITIES:
        if severity in by_severity:
            print(f"\n{severity} Severity:")
            print("-" * 70)
            
            for name, config in sorted(by_severity[severity]):
                desc = config.description if config.description else "No description"
                print(f"  • {name}")
                print(f"    {desc}")
    
    print(f"\nTotal patterns: {len(patterns)}")
    print()


def main():
    """Main CLI entry point"""
    parser = create_parser()
    args = parser.parse_args()
    
    # Diagnostics go to stderr; -v shows progress and per-file decisions
    setup_logger(level=logging.DEBUG if args.verbose else logging.WARNING)
    
    pattern_registry = PatternRegistry()
    
    if args.list_patterns:
        list_patterns(pattern_registry)
        sys.exit(0)
    
    if not args.target:
        parser.print_help(sys.stderr)
        sys.exit(EXIT_ERROR)
    
    is_remote = GitHandler.is_remote_url(args.target)
    
    if not is_remote and not Path(args.target).exists():
        print(f"Error: Path does not exist: {args.target}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    
    try:
        scanner = SecretScanner(
            pattern_registry=pattern_registry,
            entropy_threshold=args.entropy,
            scan_history=not args.no_history,
            verbose=args.verbose,
            ignore_gitignored=not args.include_gitignored,
            max_file_size=args.max_file_size,
            whitelist_file=args.whitelist
        )
    except LeakTorchError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    
    # The banner is printed once up front, before the (possibly slow) scan
    console_reporter = ReporterFactory.create(
        'console',
        show_banner=False,
        verbose=args.verbose,
        mask_secrets=not args.show_secrets
    )
    
    if not args.quiet and not args.no_banner:
        console_reporter.print_banner()
    
    try:
        if args.verbose:
            target_type = "remote repository" if is_remote else "local repository"
            print(f"Scanning {target_type}: {args.target}")
        
        findings = scanner.scan_repository(args.target, is_remote=is_remote)
        
        if args.severity:
            findings = scanner.get_findings_by_severity(args.severity)
        statistics = scanner.get_statistics(findings)
        
        if args.quiet:
            console_reporter.print_summary(statistics)
        else:
            console_reporter.report(findings, statistics)
        
        if args.output:
            reporter_kwargs = {'mask_secrets': not args.show_secrets}
            if args.format == 'json':
                reporter_kwargs['pretty'] = True
            reporter = ReporterFactory.create(args.format, **reporter_kwargs)
            reporter.save(findings, statistics, args.output)
            
            print(f"\n✓ Report exported to: {args.output}")
        
        fail_levels = SEVERITIES[:SEVERITIES.index(args.fail_on) + 1]
        failing = [f for f in findings if f.severity in fail_levels]
        exit_code = EXIT_FINDINGS if failing else EXIT_CLEAN
        
        if exit_code == EXIT_FINDINGS and not args.quiet:
            print(f"\n⚠ Exiting with code 1 ({len(failing)} finding(s) at {args.fail_on} or above)")
        
        sys.exit(exit_code)
        
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        message = str(e) if isinstance(e, LeakTorchError) else f"{type(e).__name__}: {e}"
        print(f"\nError: {message}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(EXIT_ERROR)


if __name__ == '__main__':
    main()
