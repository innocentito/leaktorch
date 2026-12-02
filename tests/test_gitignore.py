from leaktorch import GitIgnoreChecker


def test_matches_git_semantics(repo):
    repo.write('.gitignore', '/secrets/\nbuild_out\n*.env\n!keep.env\n')
    repo.write('sub/.gitignore', 'local.txt\n')
    repo.write('.git/info/exclude', 'excluded.txt\n')
    for path in ['secrets/a.py', 'app/secrets/b.py', 'sub/local.txt', 'build_out/c.py',
                 'x.env', 'keep.env', 'tracked.env', 'excluded.txt', 'plain.py']:
        repo.write(path, 'x')
    repo.git('add', '.gitignore', 'sub/.gitignore', 'keep.env')
    repo.git('add', '-f', 'tracked.env')
    repo.commit()

    checker = GitIgnoreChecker(str(repo.path))
    expected = {
        'secrets/a.py': True,       # anchored pattern
        'app/secrets/b.py': False,  # ... only matches at the root
        'sub/local.txt': True,      # nested .gitignore
        'build_out/c.py': True,     # directory pattern without trailing slash
        'x.env': True,
        'keep.env': False,          # negation
        'tracked.env': False,       # matches *.env but is committed: not protected
        'excluded.txt': True,       # .git/info/exclude
        'plain.py': False,
    }
    checker.check_many(expected)
    assert {path: checker.is_ignored(path) for path in expected} == expected
    assert checker.is_ignored(str(repo.path / 'x.env'))  # absolute paths work too


def test_status_without_gitignore(repo):
    checker = GitIgnoreChecker(str(repo.path))
    assert checker.get_ignore_status()['has_gitignore'] is False
    assert checker.is_ignored('anything.py') is False
