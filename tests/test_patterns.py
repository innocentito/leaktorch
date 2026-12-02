import pytest

from leaktorch import PatternRegistry, PatternConfig
from leaktorch.scanner import SecretScanner

import fakes


def scan(line: str, path: str = 'src/app.py'):
    return SecretScanner().scan_content(line, path)


def types(findings):
    return {f.secret_type for f in findings}


@pytest.mark.parametrize('line, expected_type, expected_secret', [
    (f'AWS = "{fakes.AWS_KEY}"', 'AWS Access Key', fakes.AWS_KEY),
    (f'token: {fakes.GITHUB_PAT}', 'GitHub Personal Access Token', fakes.GITHUB_PAT),
    (f'STRIPE = "{fakes.STRIPE_TEST_KEY}"', 'Stripe Test API Key', fakes.STRIPE_TEST_KEY),
    (f'api_key = "{fakes.RANDOM_ALNUM}"', 'Generic API Key', fakes.RANDOM_ALNUM),
    (f'APIKEY={fakes.RANDOM_ALNUM}', 'Generic API Key', fakes.RANDOM_ALNUM),
    (f'API_KEY = "{fakes.RANDOM_HEX}"', 'Generic API Key', fakes.RANDOM_HEX),
    (f'password = "{fakes.LOGIN_VALUE}"', 'Password in Code', fakes.LOGIN_VALUE),
    (f'url = "postgres://admin:{fakes.DB_LOGIN_VALUE}@db:5432/app"', 'Database Connection String', fakes.DB_LOGIN_VALUE),
    (f'url = "mongodb+srv://admin:{fakes.DB_LOGIN_VALUE}@cluster0"', 'Database Connection String', fakes.DB_LOGIN_VALUE),
])
def test_detects_secret_and_reports_only_the_value(line, expected_type, expected_secret):
    findings = [f for f in scan(line) if f.secret_type == expected_type]
    assert len(findings) == 1
    assert findings[0].matched_string == expected_secret


@pytest.mark.parametrize('line', [
    'akia' + 'z7q3xk9lmn2pr4tv',                              # AWS keys are upper case
    'ask0123456789abcdef0123456789abcdef',                     # "sk" inside a word is no Twilio key
    '# docs: bearer authentication is used',                   # Bearer needs a real token
    'if password == stored_password_hash: pass',               # comparison, not assignment
    'password = os.getenv("DB_PASSWORD")',                     # reference
    'password = "${DB_PASSWORD}"',                             # placeholder
    'password = settings.database.password',                   # attribute reference
    'secret_token = "aaaaaaaabbbbbbbbccccccccdddddddd"',       # low entropy
    'api_key = "your_api_key_here_0123456789abcdef"',          # placeholder text
    'api_key = "' + 'x' * 40 + '"',                           # repeated characters
    'token = "' + fakes.RANDOM_ALNUM + 'abcdefghijklmnop"',    # too long for the generic pattern
])
def test_no_false_positive(line):
    assert scan(line) == []


def test_keyword_patterns_are_case_insensitive_token_patterns_are_not():
    registry = PatternRegistry()
    assert registry.get_pattern('Generic API Key').ignore_case
    assert not registry.get_pattern('AWS Access Key').ignore_case


def test_custom_pattern_with_secret_group_and_min_entropy():
    registry = PatternRegistry()
    registry.register(PatternConfig(
        name='Custom', pattern=r'custom_pw\s*=\s*(?P<secret>\S{12,})',
        severity='HIGH', ignore_case=True, min_entropy=3.0,
    ))
    scanner = SecretScanner(pattern_registry=registry)
    found = scanner.scan_content('CUSTOM_PW = Zq8vR2pL5xYt', 'a.cfg')
    assert [f.matched_string for f in found if f.secret_type == 'Custom'] == ['Zq8vR2pL5xYt']
    assert scanner.scan_content('custom_pw = abababababab', 'b.cfg') == []


def test_entropy_threshold_override():
    line = f'api_key = "{fakes.RANDOM_ALNUM}"'
    assert scan(line)
    assert SecretScanner(entropy_threshold=6.0).scan_content(line, 'a.py') == []


def test_severity_reduced_in_tests_and_comments():
    scanner = SecretScanner()
    normal = scanner.scan_content(f'K = "{fakes.AWS_KEY}"', 'src/a.py')
    in_test = SecretScanner().scan_content(f'K = "{fakes.AWS_KEY}"', 'tests/test_a.py')
    in_comment = SecretScanner().scan_content(f'# K = "{fakes.AWS_KEY}"', 'src/b.py')
    assert normal[0].severity == 'CRITICAL'
    assert in_test[0].severity == 'HIGH'
    assert in_comment[0].severity == 'HIGH'


def test_multiple_findings_get_correct_line_numbers():
    content = '\n'.join(['x = 1', f'a = "{fakes.AWS_KEY}"', '', f't = "{fakes.GITHUB_PAT}"'])
    found = {f.secret_type: f.line_number for f in scan(content)}
    assert found == {'AWS Access Key': 2, 'GitHub Personal Access Token': 4}
