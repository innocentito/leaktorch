import math

from leaktorch import Finding


def make(secret='abcd1234efgh', line=None):
    return Finding(
        secret_type='T', matched_string=secret, line_content=line or f'x = "{secret}"',
        line_number=1, file_path='a.py', severity='HIGH',
    )


def test_entropy():
    assert Finding.calculate_entropy('') == 0.0
    assert Finding.calculate_entropy('aaaa') == 0.0
    assert math.isclose(Finding.calculate_entropy('abcd'), 2.0)
    assert math.isclose(Finding.calculate_entropy('0123456789abcdef'), 4.0)


def test_display_helpers_mask_value_in_line():
    finding = make()
    assert finding.display_match() == 'abc******fgh'
    assert finding.display_line() == 'x = "abc******fgh"'
    assert finding.display_line(mask=False) == 'x = "abcd1234efgh"'


def test_to_dict_masks_by_default():
    data = make().to_dict()
    assert 'abcd1234efgh' not in str(data)
    assert 'abcd1234efgh' in str(make().to_dict(mask_secrets=False))


def test_equality_ignores_commit():
    a, b = make(), make()
    b.commit_hash = 'f' * 40
    assert a == b and len({a, b}) == 1
