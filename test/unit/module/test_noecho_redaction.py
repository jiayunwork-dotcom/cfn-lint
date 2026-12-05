"""
Tests for provenance aware redaction of NoEcho parameter values.

The repository fixtures ``test/fixtures/templates/bad/noecho.yaml`` and
``test/fixtures/templates/good/functions_findinmap.yaml`` are used as the
base for the scenarios below.  The fix keeps running the real value based
checks; only the text rendered into diagnostics is masked when it originates
from a protected String NoEcho parameter.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cfnlint import lint, lint_file
from cfnlint.config import ManualArgs
from cfnlint.context import create_context_for_template
from cfnlint.context.parameters import ParameterSet
from cfnlint.formatters.json import JsonFormatter
from cfnlint.redaction import (
    REDACTED,
    NoEchoRedactor,
    expression_uses_protected,
    is_noecho_enabled,
)
from cfnlint.template import Template

REPO_ROOT = Path(__file__).resolve().parents[3]
NOECHO_FIXTURE = REPO_ROOT / "test" / "fixtures" / "templates" / "bad" / "noecho.yaml"
FINDINMAP_FIXTURE = (
    REPO_ROOT / "test" / "fixtures" / "templates" / "good" / "functions_findinmap.yaml"
)

REGION = "us-east-1"

SECRET_VALUE_A = "SecretMapKeyAlpha-9f3a"
SECRET_VALUE_B = "SecretMapKeyBeta-7b1c"
CLI_SECRET = "CliParameterSecret-111"
PARAMETER_FILE_SECRET = "ParameterFileSecret-222"
LITERAL_SECRET = "LiteralSecretValue-9f3a"

REDACTED_FIRST_LEVEL_MESSAGE = (
    f"{REDACTED} is not one of ['us-east-1'] for mapping 'myMap'"
)


def lint_text(text: str, parameters=None):
    config_kwargs = {"regions": [REGION]}
    if parameters is not None:
        config_kwargs["parameters"] = [ParameterSet(parameters=parameters)]
    return lint(text, config=ManualArgs(**config_kwargs))


def json_payload(matches) -> list[dict]:
    output = JsonFormatter().print_matches(matches, None, ManualArgs(regions=[REGION]))
    return json.loads(output)


def assert_secret_absent(matches, secret: str) -> None:
    for match in matches:
        assert secret not in match.message, match.message
        assert secret not in repr(match), repr(match)
    payload = json_payload(matches)
    assert secret not in json.dumps(payload)


def derived_findinmap_template(parameters_block: str, extra_resources: str) -> str:
    """Build a variant of the repository functions_findinmap.yaml fixture."""
    lines = FINDINMAP_FIXTURE.read_text(encoding="utf-8").splitlines(keepends=True)
    return lines[0] + parameters_block + "".join(lines[1:]) + extra_resources


def protected_parameters_block(secret: str, noecho_fragment: str) -> str:
    return (
        "Parameters:\n"
        "  NoEchoSecretKey:\n"
        "    Type: String\n"
        f"    Default: {secret}\n"
        f"    NoEcho: {noecho_fragment}\n"
    )


PROTECTED_LOOKUP_RESOURCE = (
    "  SecretKeyLookup:\n"
    "    Type: AWS::EC2::Instance\n"
    "    Properties:\n"
    "      ImageId: !FindInMap [myMap, !Ref NoEchoSecretKey, 32]\n"
)

TWO_PROTECTED_LOOKUP_RESOURCES = (
    "  SecretKeyLookupOne:\n"
    "    Type: AWS::EC2::Instance\n"
    "    Properties:\n"
    "      ImageId: !FindInMap [myMap, !Ref NoEchoSecretKey, 32]\n"
    "  SecretKeyLookupTwo:\n"
    "    Type: AWS::EC2::Instance\n"
    "    Properties:\n"
    "      ImageId: !FindInMap [myMap, !Ref NoEchoSecretKey, 32]\n"
)


def redacted_findinmap_matches(matches):
    return [
        match
        for match in matches
        if match.rule.id == "E1011" and REDACTED in match.message
    ]


# ---------------------------------------------------------------------------
# The two repository fixtures keep their existing behaviour
# ---------------------------------------------------------------------------


def test_named_fixtures_exist():
    assert NOECHO_FIXTURE.is_file()
    assert FINDINMAP_FIXTURE.is_file()


def test_noecho_fixture_reports_w2010_and_never_leaks_default():
    text = NOECHO_FIXTURE.read_text(encoding="utf-8")

    matches = lint_text(text)

    # Rule hits and ordering are unchanged for the repository fixture.
    assert [match.rule.id for match in matches] == ["W2010", "W2010"]
    assert matches[0].message == (
        "Don't use 'NoEcho' parameter 'NoEchoParam' in resource metadata"
    )
    assert matches[1].message == matches[0].message
    assert matches[0].linenumber == 13
    assert matches[1].linenumber == 19

    # The protected Default value must not appear anywhere in the public
    # representations.
    assert_secret_absent(matches, "NoEchoWasEchoed")

    payload = json_payload(matches)
    assert [item["Rule"]["Id"] for item in payload] == ["W2010", "W2010"]
    for item, match in zip(payload, matches):
        assert item["Id"] == match.id
        assert item["ParentId"] == match.parent_id
        assert item["Message"] == match.message

    # Re-running the same entry yields the same stable identifiers.
    again = lint_text(text)
    assert [match.id for match in again] == [match.id for match in matches]

    # lint_file honours the same display rules.
    file_matches = lint_file(NOECHO_FIXTURE, config=ManualArgs(regions=[REGION]))
    assert [match.rule.id for match in file_matches] == ["W2010", "W2010"]
    assert_secret_absent(file_matches, "NoEchoWasEchoed")


def test_functions_findinmap_fixture_diagnostics_are_unchanged():
    matches = lint_file(FINDINMAP_FIXTURE, config=ManualArgs(regions=[REGION]))

    assert [match.rule.id for match in matches] == ["E7001", "E7001"]
    assert matches[0].linenumber == 7
    assert matches[1].linenumber == 7
    assert "32 does not match any of the regexes" in matches[0].message
    assert "64 does not match any of the regexes" in matches[1].message
    # The fixture has no NoEcho parameter, so nothing is redacted.
    assert all(REDACTED not in match.message for match in matches)


# ---------------------------------------------------------------------------
# Fn::FindInMap lookup keys derived from functions_findinmap.yaml
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "noecho_fragment",
    ["true", '"true"', '"True"', '"TRUE"'],
)
def test_findinmap_protected_key_is_redacted_for_all_true_forms(noecho_fragment):
    template = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, noecho_fragment),
        PROTECTED_LOOKUP_RESOURCE,
    )

    matches = lint_text(template)
    redacted = redacted_findinmap_matches(matches)

    assert len(redacted) == 1
    match = redacted[0]
    assert match.message == REDACTED_FIRST_LEVEL_MESSAGE
    assert REDACTED in repr(match)
    assert match.parent_id is None

    # The original fixture diagnostics still fire alongside the new one.
    assert [m.rule.id for m in matches].count("E7001") == 2
    assert_secret_absent(matches, SECRET_VALUE_A)

    payload = json_payload(matches)
    redacted_json = [
        item
        for item in payload
        if item["Rule"]["Id"] == "E1011" and REDACTED in item["Message"]
    ]
    assert len(redacted_json) == 1
    assert redacted_json[0]["Message"] == REDACTED_FIRST_LEVEL_MESSAGE
    assert redacted_json[0]["Id"] == match.id
    assert redacted_json[0]["ParentId"] == match.parent_id


@pytest.mark.parametrize("noecho_fragment", ["false", '"false"'])
def test_findinmap_unprotected_noecho_false_key_still_shown(noecho_fragment):
    template = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, noecho_fragment),
        PROTECTED_LOOKUP_RESOURCE,
    )

    matches = lint_text(template)
    failing = [m for m in matches if m.rule.id == "E1011"]

    assert len(failing) == 1
    assert failing[0].message == (
        f"'{SECRET_VALUE_A}' is not one of ['us-east-1'] for mapping 'myMap'"
    )


def test_findinmap_literal_with_same_text_is_not_redacted():
    """Same text written as a literal map key stays visible."""
    literal_resource = (
        "  LiteralKeyLookup:\n"
        "    Type: AWS::EC2::Instance\n"
        f"    Properties:\n"
        f"      ImageId: !FindInMap [myMap, {SECRET_VALUE_A}, 32]\n"
    )
    template = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        literal_resource,
    )

    matches = lint_text(template)
    failing = [m for m in matches if m.rule.id == "E1011"]
    assert len(failing) == 1
    assert SECRET_VALUE_A in failing[0].message
    assert REDACTED not in failing[0].message


def test_findinmap_unprotected_parameter_with_same_text_is_not_redacted():
    """Same text resolved from an unprotected parameter stays visible."""
    plain_block = (
        "Parameters:\n"
        "  PlainSecretKey:\n"
        "    Type: String\n"
        f"    Default: {SECRET_VALUE_A}\n"
    )
    plain_resource = (
        "  PlainKeyLookup:\n"
        "    Type: AWS::EC2::Instance\n"
        "    Properties:\n"
        "      ImageId: !FindInMap [myMap, !Ref PlainSecretKey, 32]\n"
    )
    template = derived_findinmap_template(plain_block, plain_resource)

    matches = lint_text(template)
    failing = [m for m in matches if m.rule.id == "E1011"]
    assert len(failing) == 1
    assert failing[0].message == (
        f"'{SECRET_VALUE_A}' is not one of ['us-east-1'] for mapping 'myMap'"
    )


def test_id_stable_when_only_protected_value_changes_in_lint_text():
    template_a = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )
    template_b = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_B, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )

    match_a = redacted_findinmap_matches(lint_text(template_a))[0]
    match_b = redacted_findinmap_matches(lint_text(template_b))[0]

    assert match_a.message == match_b.message == REDACTED_FIRST_LEVEL_MESSAGE
    assert (
        match_a.rule.id,
        match_a.linenumber,
        match_a.columnnumber,
        match_a.linenumberend,
        match_a.columnnumberend,
        match_a.message,
        match_a.parent_id,
    ) == (
        match_b.rule.id,
        match_b.linenumber,
        match_b.columnnumber,
        match_b.linenumberend,
        match_b.columnnumberend,
        match_b.message,
        match_b.parent_id,
    )
    # The deterministic Match id is derived from the public repr, so it is
    # invariant to the protected value once the message is redacted.
    assert match_a.id == match_b.id


def test_id_stable_when_only_protected_value_changes_in_lint_file(tmp_path):
    template_path = tmp_path / "functions_findinmap_variant.yaml"
    template_a = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )
    template_b = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_B, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )

    template_path.write_text(template_a, encoding="utf-8")
    match_a = redacted_findinmap_matches(
        lint_file(template_path, config=ManualArgs(regions=[REGION]))
    )[0]

    # Same entry/path, only the protected Default value changes.
    template_path.write_text(template_b, encoding="utf-8")
    match_b = redacted_findinmap_matches(
        lint_file(template_path, config=ManualArgs(regions=[REGION]))
    )[0]

    assert match_a.filename == match_b.filename
    assert match_a.id == match_b.id
    assert match_a.message == match_b.message


def test_distinct_source_locations_get_distinct_ids():
    template = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        TWO_PROTECTED_LOOKUP_RESOURCES,
    )

    matches = redacted_findinmap_matches(lint_text(template))

    assert len(matches) == 2
    assert matches[0].linenumber != matches[1].linenumber
    assert len({match.id for match in matches}) == 2


# ---------------------------------------------------------------------------
# Ref and Fn::Sub concatenation paths
# ---------------------------------------------------------------------------


REF_PARAMETER_TEMPLATE = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  SecretParam:
    Type: String
    Default: TemplateDefaultSecret-000
    NoEcho: true
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref SecretParam
"""


def test_ref_parameters_value_suffix_is_redacted():
    matches = lint_text(REF_PARAMETER_TEMPLATE, parameters={"SecretParam": CLI_SECRET})

    resolved = [match for match in matches if match.rule.id == "W1030"]
    assert len(resolved) == 1
    message = resolved[0].message

    assert CLI_SECRET not in message
    assert "TemplateDefaultSecret-000" not in message
    assert message.endswith(f"when 'Ref' is resolved to {REDACTED}")
    assert REDACTED in repr(resolved[0])
    # The parameter name and rule are preserved.
    assert "'SecretParam'" in message
    assert resolved[0].rule.id == "W1030"

    payload = json_payload(matches)
    assert all(CLI_SECRET not in item["Message"] for item in payload)


def test_ref_default_value_never_appears_in_resolved_message():
    matches = lint_text(REF_PARAMETER_TEMPLATE)

    resolved = [match for match in matches if match.rule.id == "W1030"]
    assert len(resolved) == 1
    assert "TemplateDefaultSecret-000" not in resolved[0].message
    # The cleaned message keeps the Ref expression (parameter name).
    assert "{'Ref': 'SecretParam'}" in resolved[0].message


SUB_STRING_TEMPLATE = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  SecretParam:
    Type: String
    Default: SubConcatSecret-9f3a
    NoEcho: true
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "prefix-${SecretParam}-suffix"
"""


def test_sub_concatenated_protected_value_is_not_displayed():
    matches = lint_text(SUB_STRING_TEMPLATE)

    resolved = [match for match in matches if match.rule.id == "W1031"]
    assert len(resolved) == 1
    assert "SubConcatSecret-9f3a" not in resolved[0].message
    assert "prefix-${SecretParam}-suffix" in resolved[0].message
    assert_secret_absent(matches, "SubConcatSecret-9f3a")


SUB_MAPPING_REF_TEMPLATE = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  SecretParam:
    Type: String
    Default: SubMappingSecret-9f3a
    NoEcho: true
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName:
        Fn::Sub:
          - "prefix-${X}-suffix"
          - X: !Ref SecretParam
"""


def test_sub_replacement_mapping_ref_uses_actual_protected_value():
    matches = lint_text(SUB_MAPPING_REF_TEMPLATE)

    resolved = [match for match in matches if match.rule.id == "W1031"]
    assert len(resolved) == 1
    # The concatenated resolved string must not leak the mapping's resolved
    # value; the template expression (including the Ref parameter name) is
    # what remains.
    assert "SubMappingSecret-9f3a" not in resolved[0].message
    assert "{'X': {'Ref': 'SecretParam'}}" in resolved[0].message
    assert_secret_absent(matches, "SubMappingSecret-9f3a")


SUB_MAPPING_LITERAL_TEMPLATE = f"""\
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName:
        Fn::Sub:
          - "prefix-${{X}}-suffix"
          - X: {LITERAL_SECRET}
"""


def test_sub_replacement_mapping_literal_still_displayed():
    matches = lint_text(SUB_MAPPING_LITERAL_TEMPLATE)

    resolved = [match for match in matches if match.rule.id == "W1031"]
    assert len(resolved) == 1
    # Provenance: the mapping value is a literal in the template, so the
    # existing display behaviour (showing the template expression) is kept.
    assert LITERAL_SECRET in resolved[0].message


def test_parameter_file_value_suffix_is_redacted(tmp_path):
    # The parameter file format is a list of ParameterKey/ParameterValue
    # entries; expand_parameter_files turns it into a ParameterSet with a
    # source path.  Exercise the same context directly.
    params_path = tmp_path / "parameters.json"
    params_path.write_text(
        json.dumps(
            [
                {
                    "ParameterKey": "SecretParam",
                    "ParameterValue": PARAMETER_FILE_SECRET,
                }
            ]
        ),
        encoding="utf-8",
    )
    parameter_set = ParameterSet(
        source=str(params_path),
        parameters={"SecretParam": PARAMETER_FILE_SECRET},
    )

    matches = lint(
        REF_PARAMETER_TEMPLATE,
        config=ManualArgs(regions=[REGION], parameters=[parameter_set]),
    )

    resolved = [match for match in matches if match.rule.id == "W1030"]
    assert len(resolved) == 1
    message = resolved[0].message
    assert PARAMETER_FILE_SECRET not in message
    assert "TemplateDefaultSecret-000" not in message
    # The source-file branch appends the redacted value and the file list.
    assert f"to {REDACTED} from [" in message
    assert str(params_path) in message
    assert_secret_absent(matches, PARAMETER_FILE_SECRET)


# ---------------------------------------------------------------------------
# Entry points: CLI JSON and run isolation
# ---------------------------------------------------------------------------


def test_cli_json_matches_api_contract_and_redacts(tmp_path):
    template_text = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )
    template_path = tmp_path / "variant.yaml"
    template_path.write_text(template_text, encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "cfnlint.runner.cli",
            "-f",
            "json",
            "-t",
            str(template_path),
            "--regions",
            REGION,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    # E7001 (two inherited fixtures) and E1011 are errors -> exit code 2.
    assert proc.returncode == 2, proc.stderr
    payload = json.loads(proc.stdout)
    assert SECRET_VALUE_A not in proc.stdout

    cli_redacted = [
        item
        for item in payload
        if item["Rule"]["Id"] == "E1011" and REDACTED in item["Message"]
    ]
    assert len(cli_redacted) == 1
    cli_match = cli_redacted[0]
    assert cli_match["Message"] == REDACTED_FIRST_LEVEL_MESSAGE

    api_matches = lint_file(template_path, config=ManualArgs(regions=[REGION]))
    api_match = redacted_findinmap_matches(api_matches)[0]

    # JSON Id / ParentId are exactly Match.id / Match.parent_id.
    assert cli_match["Id"] == api_match.id
    assert cli_match["ParentId"] == api_match.parent_id
    assert cli_match["Message"] == api_match.message
    assert cli_match["Location"]["Start"]["LineNumber"] == api_match.linenumber
    assert cli_match["Level"] == api_match.rule.severity.capitalize()


def test_cli_json_on_repository_noecho_fixture(tmp_path):
    # Copy the named fixture into a temp location and run the CLI exactly as
    # the task entry point describes.
    target = tmp_path / "noecho.yaml"
    target.write_text(NOECHO_FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "cfnlint.runner.cli",
            "-f",
            "json",
            "-t",
            str(target),
            "--regions",
            REGION,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    # Two W2010 warnings -> exit code 4.
    assert proc.returncode == 4, proc.stderr
    payload = json.loads(proc.stdout)
    assert [item["Rule"]["Id"] for item in payload] == ["W2010", "W2010"]
    assert "NoEchoWasEchoed" not in proc.stdout
    for item in payload:
        assert "NoEchoParam" in item["Message"]


def test_sequential_and_parallel_runs_match_individual_runs():
    template_a = derived_findinmap_template(
        protected_parameters_block(SECRET_VALUE_A, "true"),
        PROTECTED_LOOKUP_RESOURCE,
    )
    template_b = REF_PARAMETER_TEMPLATE

    def signature(text, parameters=None):
        return [
            (match.rule.id, match.linenumber, match.message, match.id, match.parent_id)
            for match in lint_text(text, parameters=parameters)
        ]

    solo_a = signature(template_a)
    solo_b = signature(template_b, parameters={"SecretParam": CLI_SECRET})

    # Sequential re-runs.
    assert signature(template_a) == solo_a
    assert signature(template_b, parameters={"SecretParam": CLI_SECRET}) == solo_b

    # Parallel runs of two different templates must be identical to solo runs.
    with ThreadPoolExecutor(max_workers=2) as executor:
        future_a = executor.submit(signature, template_a)
        future_b = executor.submit(signature, template_b, {"SecretParam": CLI_SECRET})
        parallel_a = future_a.result()
        parallel_b = future_b.result()

    assert parallel_a == solo_a
    assert parallel_b == solo_b


# ---------------------------------------------------------------------------
# Redaction policy / provenance tracer unit checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        (True, True),
        ("true", True),
        ("True", True),
        ("TRUE", True),
        (False, False),
        ("false", False),
        ("False", False),
        ("TRUE ", False),
        (1, False),
        (None, False),
    ],
)
def test_is_noecho_enabled_forms(value, expected):
    assert is_noecho_enabled(value) is expected


def test_tracer_distinguishes_provenance():
    protected = frozenset({"Secret"})

    # Direct protected Ref.
    assert expression_uses_protected({"Ref": "Secret"}, protected)
    # A literal string with the same text is not derived from the parameter.
    assert not expression_uses_protected("Secret", protected)
    # Unprotected Ref.
    assert not expression_uses_protected({"Ref": "Plain"}, protected)
    # Bare Sub template referencing the protected parameter.
    assert expression_uses_protected({"Fn::Sub": "a-${Secret}-b"}, protected)
    # Sub replacement mapping fed by a protected Ref: follow the mapping.
    assert expression_uses_protected(
        {"Fn::Sub": ["a-${X}-b", {"X": {"Ref": "Secret"}}]}, protected
    )
    # Sub replacement mapping fed by a literal with identical text.
    assert not expression_uses_protected(
        {"Fn::Sub": ["a-${X}-b", {"X": "Secret"}]}, protected
    )
    # Sub replacement mapping fed by an unprotected Ref.
    assert not expression_uses_protected(
        {"Fn::Sub": ["a-${X}-b", {"X": {"Ref": "Plain"}}]}, protected
    )
    # Nested intrinsic arguments are traced as well.
    assert expression_uses_protected(
        {"Fn::Join": ["-", [{"Ref": "Secret"}, "x"]]}, protected
    )
    assert not expression_uses_protected(
        {"Fn::Join": ["-", [{"Ref": "Plain"}, "x"]]}, protected
    )


def test_redactor_builds_only_for_string_noecho_parameters():
    cfn = Template(
        "",
        {
            "Parameters": {
                "StringSecret": {"Type": "String", "NoEcho": True, "Default": "s"},
                "StringTextSecret": {"Type": "String", "NoEcho": "True"},
                "StringFalse": {"Type": "String", "NoEcho": "false"},
                "NumberSecret": {"Type": "Number", "NoEcho": True},
                "PlainString": {"Type": "String"},
            },
            "Resources": {},
        },
        regions=[REGION],
    )
    context = create_context_for_template(cfn)
    redactor = NoEchoRedactor(context)

    assert redactor.protected_names == frozenset({"StringSecret", "StringTextSecret"})
    assert redactor.is_protected_name("StringSecret")
    assert not redactor.is_protected_name("NumberSecret")
    assert not redactor.is_protected_name("PlainString")

    # Non-protected rendering keeps the ordinary repr.
    assert redactor.render("value", {"Ref": "PlainString"}) == "'value'"
    # Protected provenance replaces the whole rendered occurrence.
    assert redactor.render("whatever-the-value-is", {"Ref": "StringSecret"}) == REDACTED
