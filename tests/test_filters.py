import pytest

from leaktorch import FileFilter
from leaktorch.scanner import SecretScanner

import fakes


@pytest.mark.parametrize('path, skipped', [
    ('node_modules/pkg/index.js', True),
    ('src/node_modules/pkg/index.js', True),
    ('foo.egg-info/PKG-INFO', True),
    ('public/assets/app.js', True),
    ('image.PNG', True),
    ('package-lock.json', True),
    ('latest/config.py', False),    # "test/" substring
    ('contest/a.py', False),
    ('myenv/settings.py', False),   # "env/" substring
    ('env/production.env', False),
    ('cabin/run.sh', False),        # "bin/" substring
    ('rebuild/x.py', False),
    ('assets/public/a.js', False),
    ('tests/test_a.py', False),     # tests are scanned, with reduced severity
])
def test_should_skip(path, skipped):
    assert FileFilter.should_skip(path) is skipped


@pytest.mark.parametrize('path, is_test', [
    ('tests/a.py', True),
    ('src/__tests__/a.js', True),
    ('test_x.py', True),
    ('pkg/x_test.go', True),
    ('src/foo.spec.ts', True),
    ('app/conftest.py', True),
    ('latest_version.py', False),
    ('inspec.py', False),
    ('contest/a.py', False),
])
def test_is_test_file(path, is_test):
    assert SecretScanner()._is_test_file(path) is is_test


@pytest.mark.parametrize('secret_type, value, free_form, is_fp', [
    ('Stripe Test API Key', fakes.STRIPE_TEST_KEY, False, False),   # "test" in a token format
    ('Generic Secret', 'latestReleaseKey9f8a7b6c5d4e3f2a1b0c', True, False),  # "test" inside a word
    ('Generic Secret', 'my_test_secret_value_1234567890ab', True, True),
    ('Password in Code', '${DB_PASSWORD}', True, True),
    ('Password in Code', 'os.getenv("X")', True, True),
    ('Password in Code', fakes.LOGIN_VALUE, True, False),
    ('GitHub Personal Access Token', 'ghp_' + 'x' * 36, False, True),
    ('AWS Access Key', 'AKIA' + '0' * 16, False, True),
    ('AWS Access Key', 'AKIAIOSFODNN7EXAMPLE', False, True),
])
def test_false_positive_filter(secret_type, value, free_form, is_fp):
    assert SecretScanner()._is_false_positive(secret_type, value, free_form) is is_fp
