"""Hardcoded-credential detection.

The point of these tests is precision: a credential scanner that fires on
documentation, comments and placeholders is worse than none, because its
output stops being read.
"""

from __future__ import annotations

from src.analysis.secrets import scan_secrets, shannon_entropy


def py(code: str):
    return scan_secrets(code, "t.py", "python")


def js(code: str):
    return scan_secrets(code, "t.js", "javascript")


# -- true positives --------------------------------------------------------

def test_aws_access_key_shape():
    findings = py('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    assert len(findings) == 1
    assert findings[0].rule_id == "secret-known-shape"
    assert findings[0].cwe == "CWE-798"


def test_github_token_shape_in_javascript():
    findings = js('const t = "ghp_' + "a" * 36 + '";\n')
    assert len(findings) == 1
    assert findings[0].rule_id == "secret-known-shape"


def test_private_key_header():
    findings = py('KEY = """-----BEGIN RSA PRIVATE KEY-----"""\n')
    assert len(findings) == 1


def test_named_literal_credential():
    findings = py('DB_PASSWORD = "sup3rS3cretPa55"\n')
    assert len(findings) == 1
    assert findings[0].rule_id == "secret-named-assign"


def test_high_entropy_literal_is_escalated():
    findings = py('SIGNING_KEY = "9f2b4c8e1a7d3f5b6c9e0a2d4f8b1c3e5a7d9f0b"\n')
    assert len(findings) == 1
    assert findings[0].rule_id == "secret-high-entropy"
    assert findings[0].confidence > 0.8


def test_object_literal_property_in_javascript():
    findings = js('const cfg = { clientSecret: "s3cretV4lueHere99" };\n')
    assert len(findings) == 1


def test_keyword_argument_in_python():
    findings = py('connect(host="db", password="r3alPassw0rdValue")\n')
    assert len(findings) == 1


# -- precision -------------------------------------------------------------

def test_environment_lookup_is_not_a_secret():
    assert py('import os\nAPI_KEY = os.environ["API_KEY"]\n') == []
    assert js("const k = process.env.API_KEY;\n") == []


def test_placeholders_are_not_secrets():
    code = (
        'API_KEY = "your-api-key-here"\n'
        'PASSWORD = "changeme"\n'
        'TOKEN = "<token>"\n'
        'SECRET = "replace_me"\n'
        'KEY = "example-value-only"\n'
        'PWD = "insert-password"\n'
    )
    assert py(code) == []


def test_commented_credential_is_not_a_secret():
    assert py('# password = "realLookingSecret123"\nx = 1\n') == []
    assert js('// const password = "realLookingSecret123";\nconst x = 1;\n') == []


def test_docstring_example_is_not_a_secret():
    assert py('"""Set API_KEY = \'abc123xyz\' in the environment."""\nx = 1\n') == []


def test_format_placeholder_is_not_a_secret():
    assert py('token = "{token}"\npassword = "%s"\n') == []
    assert js("const t = `${process.env.TOKEN}`;\n") == []


def test_short_value_is_not_a_secret():
    assert py('password = "abc"\n') == []


def test_unnamed_literal_without_a_known_shape_is_ignored():
    assert py('value = "aGVsbG8gd29ybGQgdGhpcyBpcyBsb25n"\n') == []


def test_variable_named_password_without_a_literal_is_ignored():
    assert py("password = get_password()\n") == []


# -- entropy helper --------------------------------------------------------

def test_entropy_ranks_random_above_repetitive():
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") < shannon_entropy(
        "9f2b4c8e1a7d3f5b6c9e"
    )


def test_entropy_of_empty_string_is_zero():
    assert shannon_entropy("") == 0.0


# -- robustness ------------------------------------------------------------

def test_syntax_error_yields_no_crash():
    assert py("def broken(:\n") == []


def test_unsupported_language_yields_nothing():
    assert scan_secrets('KEY = "AKIAIOSFODNN7EXAMPLE"', "t.rb", "ruby") == []


# -- a label is not a credential ----------------------------------------
#
# Found by scanning this project with its own scanner. `src/analysis/engine.py`
# maps category names with `"secrets": "sensitive_data"`. The key matches the
# credential-name pattern, the value is long enough and matches no
# placeholder, so it was reported as a hardcoded credential -- a false
# positive in the scanner's own source, and the kind that costs a tool its
# credibility fastest.

import pytest

from src.analysis.secrets import _classify


@pytest.mark.parametrize("value", [
    "sensitive_data",      # the actual false positive
    "my_default_value",
    "not_configured",
    "use-the-env-var",
])
def test_an_identifier_like_value_is_not_a_credential(value):
    assert _classify("secret_key", value) is None


@pytest.mark.parametrize("name,value", [
    ("api_key", "AKIAIOSFODNN7EXAMPLE"),              # known provider shape
    ("password", "correcthorsebatterystaple"),        # single-word passphrase
    ("password", "Tr0ub4dor&3"),                      # mixed case + digits
    ("api_key", "sk-proj-abc123XYZ789defghijk"),      # provider-ish token
])
def test_a_real_credential_is_still_detected(name, value):
    # The identifier filter must not be so broad that it swallows these. A
    # passphrase with no separator is the boundary case it was tuned around.
    assert _classify(name, value) is not None
