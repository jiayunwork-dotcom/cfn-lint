"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

import cfnlint.decode.cfn_yaml as cfn_yaml
from cfnlint.config import ConfigMixIn
from cfnlint.formatters import JsonFormatter
from cfnlint.rules import Rules
from cfnlint.rules.helpers.nested_noecho import (
    REASON_ANCESTOR_CYCLE,
    REASON_CONDITIONS,
    REASON_NOT_REGULAR_FILE,
    REASON_NOT_RELATIVE,
    REASON_OUTSIDE_ROOT,
    REASON_TRANSFORM,
    NestedStackLoader,
)
from cfnlint.rules.outputs.NestedNoEcho import (
    NestedNoEchoOutputSensitive,
    NestedNoEchoOutputUnknown,
)
from cfnlint.rules.resources.cloudformation.NestedStackParameters import (
    NestedStackParameters,
)
from cfnlint.runner import Runner
from cfnlint.runner.template.runner import _run_template

REPO_ROOT = Path(__file__).resolve().parents[4]
FIXTURE_DIR = REPO_ROOT / "test" / "fixtures" / "templates" / "nested_noecho"
TOP_TEMPLATE = FIXTURE_DIR / "template.yaml"
REPO_NESTED_FIXTURE_DIR = (
    REPO_ROOT
    / "test"
    / "fixtures"
    / "templates"
    / "bad"
    / "resources"
    / "cloudformation"
)
REPO_CONDITIONS_STACKS = REPO_NESTED_FIXTURE_DIR / "stacks.yaml"
REPO_NOECHO_FIXTURE = (
    REPO_ROOT / "test" / "fixtures" / "templates" / "bad" / "noecho.yaml"
)
REPO_BAD_DIR = REPO_ROOT / "test" / "fixtures" / "templates" / "bad"

# Outputs in test/fixtures/templates/nested_noecho/template.yaml that must
# reach a NoEcho (sensitive) parameter.
EXPECTED_E2025 = {
    "OutDirectSecret",
    "OutTopNoEchoViaChild",
    "OutChildOwnNoEcho",
    "OutInstanceB",
    "OutJoinSensitiveAndUnknown",
    "OutDeep",
}

# Outputs whose trace is incomplete/unknown.  OutJoinSensitiveAndUnknown is in
# both sets because its Join has both a sensitive Ref and an unknown GetAtt.
EXPECTED_W2025 = {
    "OutJoinSensitiveAndUnknown",
    "OutUnknownUrl",
    "OutMissingFile",
    "OutOutsideRoot",
    "OutCycle",
    "OutTransformChild",
    "OutConditionsChild",
    "OutUnsupportedSub",
    "OutMissingParam",
    "OutMissingOutput",
    "OutNonStackGetAtt",
}

# Secret-looking literals declared in the fixture tree; finding messages must
# never carry parameter values.
SECRET_LITERALS = [
    "NoEchoWasEchoedFixtureSecret",
    "plain-default-value",
    "literal-passed-value-a",
    "join-default-literal",
]


@pytest.fixture(autouse=True)
def _silence_decode_logger():
    logger = logging.getLogger("cfnlint.decode.decode")
    previous = logger.disabled
    logger.disabled = True
    yield
    logger.disabled = previous


def _rules(with_e3043: bool = True) -> Rules:
    rules = Rules()
    rules.register(NestedNoEchoOutputSensitive())
    rules.register(NestedNoEchoOutputUnknown())
    if with_e3043:
        rules.register(NestedStackParameters())
    return rules


def _run_rules(template_path: Path, config: ConfigMixIn, rules: Rules) -> list:
    template = cfn_yaml.load(str(template_path))
    return list(_run_template(str(template_path), template, config, rules))


def _run_fixture(
    root: Path | str = FIXTURE_DIR,
    config: ConfigMixIn | None = None,
    rules: Rules | None = None,
) -> list:
    config = config or ConfigMixIn(nested_noecho_root=str(root))
    return _run_rules(TOP_TEMPLATE, config, rules or _rules())


def _ids(matches: list, rule_id: str) -> list:
    return [m for m in matches if m.rule.id == rule_id]


def _output_names(matches: list, rule_id: str) -> set[str]:
    return {m.path[1] for m in _ids(matches, rule_id)}


class TestNestedNoEchoFixture:
    """End-to-end behavior against the nested-stack/NoEcho fixture tree."""

    def test_e2025_reports_every_sensitive_output_at_the_value(self):
        matches = _run_fixture()
        errors = _ids(matches, "E2025")
        assert _output_names(matches, "E2025") == EXPECTED_E2025
        assert len(errors) == len(EXPECTED_E2025)
        for match in errors:
            assert match.path == ["Outputs", match.path[1], "Value"]
            assert match.rule.severity == "error"
            assert match.linenumber > 0
            # The location must point at the Value node, not the Output name.
            assert match.columnnumber > 0

    def test_w2025_reports_every_unknown_output_at_the_value(self):
        matches = _run_fixture()
        warnings = _ids(matches, "W2025")
        assert _output_names(matches, "W2025") == EXPECTED_W2025
        assert len(warnings) == len(EXPECTED_W2025)
        for match in warnings:
            assert match.path == ["Outputs", match.path[1], "Value"]
            assert match.rule.severity == "warning"

    def test_error_and_warning_can_coexist_on_one_value(self):
        matches = _run_fixture()
        errors = _ids(matches, "E2025")
        warnings = _ids(matches, "W2025")
        mixed_e = [m for m in errors if m.path[1] == "OutJoinSensitiveAndUnknown"]
        mixed_w = [m for m in warnings if m.path[1] == "OutJoinSensitiveAndUnknown"]
        assert len(mixed_e) == 1 and len(mixed_w) == 1
        assert (
            mixed_e[0].path
            == mixed_w[0].path
            == [
                "Outputs",
                "OutJoinSensitiveAndUnknown",
                "Value",
            ]
        )
        assert mixed_e[0].linenumber == mixed_w[0].linenumber

    def test_messages_do_not_contain_parameter_values(self):
        matches = _run_fixture()
        message_blob = "\n".join(
            m.message for m in _ids(matches, "E2025") + _ids(matches, "W2025")
        )
        for secret in SECRET_LITERALS:
            assert secret not in message_blob

    def test_flag_off_reports_nothing_and_keeps_old_behavior(self):
        # Without --nested-noecho-root the new rules stay silent; the shared
        # loader is not installed and E3043 uses its historical path.
        matches = _run_fixture(config=ConfigMixIn(), rules=_rules())
        assert _ids(matches, "E2025") == []
        assert _ids(matches, "W2025") == []

    def test_same_child_file_is_judged_per_instance(self):
        matches = _run_fixture()
        names = _output_names(matches, "E2025")
        # PlainChildA passes a literal public value; PlainChildB passes the
        # top NoEcho parameter even though both use plain_child.yaml.
        assert "OutInstanceA" not in names
        assert "OutInstanceB" in names
        instance_b = [m for m in _ids(matches, "E2025") if m.path[1] == "OutInstanceB"][
            0
        ]
        assert instance_b.path == ["Outputs", "OutInstanceB", "Value"]

    def test_deeply_nested_chain_propagates_sensitivity(self):
        matches = _run_fixture()
        assert "OutDeep" in _output_names(matches, "E2025")

    def test_repeated_checks_reread_templates_and_have_no_cross_run_state(self):
        rules = _rules()
        enabled = ConfigMixIn(nested_noecho_root=str(FIXTURE_DIR))

        first = _run_fixture(config=enabled, rules=rules)
        assert len(_ids(first, "E2025")) == 6
        assert len(_ids(first, "W2025")) == 11

        # A second check with the switch off must not see previous findings.
        second = _run_fixture(config=ConfigMixIn(), rules=rules)
        assert _ids(second, "E2025") == []
        assert _ids(second, "W2025") == []

        # A further enabled check re-reads and reports again.
        third = _run_fixture(config=enabled, rules=rules)
        assert len(_ids(third, "E2025")) == 6
        assert len(_ids(third, "W2025")) == 11

    def test_json_formatter_serializes_findings_with_value_paths(self):
        config = ConfigMixIn(nested_noecho_root=str(FIXTURE_DIR), format="json")
        rules = _rules()
        matches = _run_fixture(config=config, rules=rules)
        output = JsonFormatter().print_matches(matches, rules, config=config)
        payload = json.loads(output)
        our = [m for m in payload if m["Rule"]["Id"] in ("E2025", "W2025")]
        assert len(our) == 17
        for item in our:
            path = item["Location"]["Path"]
            assert path[0] == "Outputs"
            assert path[2] == "Value"
            assert len(path) == 3
            assert item["Level"] in ("Error", "Warning")
        blob = json.dumps(our)
        for secret in SECRET_LITERALS:
            assert secret not in blob

    def test_repo_noecho_fixture_without_outputs_is_clean(self):
        # The repository's own bad/noecho.yaml uses NoEcho in resource
        # Metadata and has no Outputs; the new audit has nothing to report.
        config = ConfigMixIn(nested_noecho_root=str(REPO_BAD_DIR))
        matches = _run_rules(REPO_NOECHO_FIXTURE, config, _rules(with_e3043=False))
        assert _ids(matches, "E2025") == []
        assert _ids(matches, "W2025") == []


class TestNestedStackLoader:
    """Cache and strict path resolution semantics."""

    def test_each_real_path_is_read_at_most_once(self, monkeypatch, tmp_path):
        child = tmp_path / "child.yaml"
        child.write_text("Parameters: {}\n", encoding="utf-8")
        loader = NestedStackLoader(str(tmp_path))

        import cfnlint.rules.helpers.nested_noecho as module

        real_decode = module.cfn_decode
        calls = 0

        def counting_decode(filename):
            nonlocal calls
            calls += 1
            return real_decode(filename)

        monkeypatch.setattr(module, "cfn_decode", counting_decode)

        first = loader.record_for_path(child)
        second = loader.record_for_path(child)
        assert first is second
        assert first.usable
        assert calls == 1

        resolved_a = loader.resolve_template_url(
            str(tmp_path), "./child.yaml", (str(tmp_path / "top.yaml"),)
        )
        resolved_b = loader.resolve_template_url(
            str(tmp_path), "./child.yaml", (str(tmp_path / "top.yaml"),)
        )
        assert resolved_a is resolved_b
        assert calls == 1

    def test_url_scheme_and_absolute_path_are_unknown(self, tmp_path):
        loader = NestedStackLoader(str(tmp_path))
        chain = (str(tmp_path / "top.yaml"),)

        url_record = loader.resolve_template_url(
            str(tmp_path), "https://example.com/child.yaml", chain
        )
        assert url_record is not None
        assert url_record.reason == REASON_NOT_RELATIVE
        assert not url_record.usable

        s3_record = loader.resolve_template_url(
            str(tmp_path), "s3://bucket/child.yaml", chain
        )
        assert s3_record.reason == REASON_NOT_RELATIVE

        abs_record = loader.resolve_template_url(
            str(tmp_path), str(tmp_path / "child.yaml"), chain
        )
        assert abs_record.reason == REASON_NOT_RELATIVE

        non_string = loader.resolve_template_url(
            str(tmp_path), {"Fn::Sub": "${Bucket}/child.yaml"}, chain
        )
        assert non_string is None

    def test_path_outside_root_is_unknown_and_not_read(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        outside = tmp_path / "outside.yaml"
        outside.write_text("Resources: {}\n", encoding="utf-8")
        loader = NestedStackLoader(str(root))

        record = loader.resolve_template_url(
            str(root), "../outside.yaml", (str(root / "top.yaml"),)
        )
        assert record is not None
        assert record.reason == REASON_OUTSIDE_ROOT
        assert not record.usable
        assert record.real_path == str(outside.resolve())

    def test_ancestor_cycle_is_unknown(self, tmp_path):
        top = tmp_path / "top.yaml"
        top.write_text("Resources: {}\n", encoding="utf-8")
        loader = NestedStackLoader(str(tmp_path))
        top_real = str(top.resolve())

        record = loader.resolve_template_url(str(tmp_path), "./top.yaml", (top_real,))
        assert record is not None
        assert record.reason == REASON_ANCESTOR_CYCLE
        assert not record.usable

    def test_directory_and_bad_child_templates_are_unknown(self, tmp_path):
        loader = NestedStackLoader(str(tmp_path))
        chain = (str(tmp_path / "top.yaml"),)

        directory = tmp_path / "adir"
        directory.mkdir()
        dir_record = loader.resolve_template_url(str(tmp_path), "./adir", chain)
        assert dir_record.reason == REASON_NOT_REGULAR_FILE

        missing = loader.resolve_template_url(str(tmp_path), "./missing.yaml", chain)
        assert not missing.usable

        transform_child = tmp_path / "transform.yaml"
        transform_child.write_text(
            "Transform: AWS::Serverless-2016-10-31\nResources: {}\n",
            encoding="utf-8",
        )
        transform_record = loader.resolve_template_url(
            str(tmp_path), "./transform.yaml", chain
        )
        assert transform_record.reason == REASON_TRANSFORM

        conditions_child = tmp_path / "conditions.yaml"
        conditions_child.write_text(
            "Conditions:\n  Always: !Equals [true, true]\nResources: {}\n",
            encoding="utf-8",
        )
        conditions_record = loader.resolve_template_url(
            str(tmp_path), "./conditions.yaml", chain
        )
        assert conditions_record.reason == REASON_CONDITIONS

        good_child = tmp_path / "good.yaml"
        good_child.write_text(
            "Parameters:\n  One:\n    Type: String\n", encoding="utf-8"
        )
        good_record = loader.resolve_template_url(str(tmp_path), "./good.yaml", chain)
        assert good_record.usable
        assert good_record.template is not None
        assert "One" in good_record.template["Parameters"]


class TestE3043Sharing:
    """E3043 shares the loader cache and skips unknown instances."""

    def test_e3043_keeps_its_count_on_repo_nested_fixture_with_loader(self):
        # The repository's bad/resources/cloudformation/stacks.yaml drives the
        # existing E3043 negative test with 8 matches.  Running it through the
        # strict shared loader must produce the same parameter comparisons.
        config = ConfigMixIn(nested_noecho_root=str(REPO_NESTED_FIXTURE_DIR))
        matches = _run_rules(REPO_CONDITIONS_STACKS, config, _rules(with_e3043=True))
        e3043 = _ids(matches, "E3043")
        assert len(e3043) == 8

    def test_e3043_skips_unknown_instances_but_checks_known_one(self, tmp_path):
        top = tmp_path / "top.yaml"
        top.write_text(
            """
Resources:
  GoodStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./good_child.yaml
      Parameters:
        One: a
  UrlStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: https://example.com/child.yaml
      Parameters:
        One: a
  MissingStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./missing_child.yaml
      Parameters:
        One: a
""",
            encoding="utf-8",
        )
        (tmp_path / "good_child.yaml").write_text(
            """
Parameters:
  One:
    Type: String
  Two:
    Type: String
""",
            encoding="utf-8",
        )

        config = ConfigMixIn(nested_noecho_root=str(tmp_path))
        matches = _run_rules(top, config, _rules(with_e3043=True))
        e3043 = _ids(matches, "E3043")
        assert len(e3043) == 1
        message = e3043[0].message
        assert '"Two"' in message
        assert "Resources/GoodStack/Properties/Parameters" in message
        assert e3043[0].path == [
            "Resources",
            "GoodStack",
            "Properties",
            "Parameters",
        ]


class TestCliPreflight:
    """The --nested-noecho-root preconditions exit with code 2."""

    def _cli_code(self, args: list[str]) -> int:
        config = ConfigMixIn(args)
        runner = Runner(config)
        with pytest.raises(SystemExit) as exc_info:
            runner.cli()
        return exc_info.value.code

    def test_missing_directory_exits_2(self, tmp_path):
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(tmp_path / "does-not-exist"),
                "-t",
                str(TOP_TEMPLATE),
            ]
        )
        assert code == 2

    def test_root_is_a_file_exits_2(self):
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(TOP_TEMPLATE),
                "-t",
                str(TOP_TEMPLATE),
            ]
        )
        assert code == 2

    def test_top_template_outside_root_exits_2(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(root),
                "-t",
                str(TOP_TEMPLATE),
            ]
        )
        assert code == 2

    def test_top_with_conditions_exits_2_using_repo_nested_fixture(self):
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(REPO_NESTED_FIXTURE_DIR),
                "-t",
                str(REPO_CONDITIONS_STACKS),
            ]
        )
        assert code == 2

    def test_top_with_transform_exits_2(self):
        transform_top = FIXTURE_DIR / "transform_child.yaml"
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(FIXTURE_DIR),
                "-t",
                str(transform_top),
            ]
        )
        assert code == 2

    def test_top_template_is_a_directory_exits_2(self):
        code = self._cli_code(
            [
                "--nested-noecho-root",
                str(FIXTURE_DIR),
                "-t",
                str(FIXTURE_DIR),
            ]
        )
        assert code == 2

    def test_valid_cli_run_reports_findings(self):
        config = ConfigMixIn(
            [
                "--nested-noecho-root",
                str(FIXTURE_DIR),
                "-t",
                str(TOP_TEMPLATE),
                "-f",
                "json",
            ]
        )
        matches = list(Runner(config).run())
        assert len(_ids(matches, "E2025")) == 6
        assert len(_ids(matches, "W2025")) == 11

    def test_cli_without_flag_has_no_new_rule_findings(self):
        config = ConfigMixIn(
            [
                "-t",
                str(
                    REPO_ROOT
                    / "test"
                    / "fixtures"
                    / "templates"
                    / "good"
                    / "resources"
                    / "cloudformation"
                    / "stacks.yaml"
                ),
            ]
        )
        matches = list(Runner(config).run())
        assert _ids(matches, "E2025") == []
        assert _ids(matches, "W2025") == []
