"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from collections import deque

import pytest

import cfnlint.decode.cfn_yaml
from cfnlint.config import ConfigMixIn
from cfnlint.context import ParameterSet, Path, create_context_for_template
from cfnlint.helpers import FUNCTIONS
from cfnlint.jsonschema import CfnTemplateValidator
from cfnlint.rules import Rules
from cfnlint.rules.functions.RelationshipConditions import RelationshipConditions
from cfnlint.rules.resources.sqs.QueueDLQ import QueueDLQ
from cfnlint.rules.resources.sqs.QueueRedriveKeyAudit import (
    QueueRedriveKeyAudit,
    QueueRedriveKeyAuditWarning,
)
from cfnlint.runner.template.runner import _run_template
from cfnlint.template import Template


def _rules():
    rules = Rules()
    rules.register(QueueRedriveKeyAudit())
    rules.register(QueueRedriveKeyAuditWarning())
    rules.register(QueueDLQ())
    rules.register(RelationshipConditions())
    return rules


def _run(template, config):
    return list(_run_template("test.yaml", template, config, _rules()))


def _audit_config(**kwargs):
    kwargs.setdefault("sqs_redrive_key_audit", True)
    return ConfigMixIn(**kwargs)


def _queue(name, properties, condition=None):
    resource = {"Type": "AWS::SQS::Queue", "Properties": properties}
    if condition:
        resource["Condition"] = condition
    return name, resource


def _redrive_template(source_properties, target_properties, **kwargs):
    return {
        "Parameters": kwargs.get("parameters", {}),
        "Conditions": kwargs.get("conditions", {}),
        "Resources": {
            "SrcQueue": _queue(
                "SrcQueue",
                dict(
                    source_properties,
                    RedrivePolicy={
                        "deadLetterTargetArn": {"Fn::GetAtt": "DstQueue.Arn"}
                    },
                ),
                kwargs.get("source_condition"),
            )[1],
            "DstQueue": _queue(
                "DstQueue", target_properties, kwargs.get("target_condition")
            )[1],
        },
    }


class TestQueueRedriveKeyAudit:
    @pytest.fixture
    def enabled_template(self):
        return _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
            conditions={"IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]}},
            source_condition="IsEnabled",
            target_condition="IsEnabled",
        )

    def test_flag_off_reports_nothing(self, enabled_template):
        matches = _run(enabled_template, ConfigMixIn())
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []

    def test_mismatch_is_error_with_parameter_values(self, enabled_template):
        matches = _run(enabled_template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "Enabled='true'" in errors[0].message
        assert "'alias/src-key'" in errors[0].message
        assert "'alias/dst-key'" in errors[0].message
        assert errors[0].path == [
            "Resources",
            "SrcQueue",
            "Properties",
            "RedrivePolicy",
            "deadLetterTargetArn",
        ]
        # no warning when the violation is certain
        assert [m for m in matches if m.rule.id == "W3515"] == []

    def test_matching_keys_are_clean(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/same"},
            {"KmsMasterKeyId": "alias/same"},
        )
        assert _run(template, _audit_config()) == []

    def test_missing_key_is_a_violation(self):
        template = _redrive_template({}, {"KmsMasterKeyId": "alias/dst-key"})
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "missing or empty" in errors[0].message

    def test_empty_key_is_a_violation(self):
        template = _redrive_template(
            {"KmsMasterKeyId": ""}, {"KmsMasterKeyId": "alias/dst-key"}
        )
        matches = _run(template, _audit_config())
        assert len([m for m in matches if m.rule.id == "E3515"]) == 1

    def test_opaque_condition_is_a_warning(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]},
                "Environment": {"Type": "String"},
            },
            conditions={
                "IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]},
                "IsNotProd": {
                    "Fn::Not": [{"Fn::Equals": [{"Ref": "Environment"}, "prod"]}]
                },
            },
            source_condition="IsEnabled",
            target_condition="IsNotProd",
        )
        matches = _run(template, _audit_config())
        assert [m for m in matches if m.rule.id == "E3515"] == []
        warnings = [m for m in matches if m.rule.id == "W3515"]
        assert len(warnings) == 1
        assert "Enabled='true'" in warnings[0].message

    def test_unknown_key_is_a_warning(self):
        template = _redrive_template(
            {"KmsMasterKeyId": {"Ref": "KeyId"}},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={"KeyId": {"Type": "String"}},
        )
        matches = _run(template, _audit_config())
        assert [m for m in matches if m.rule.id == "E3515"] == []
        assert len([m for m in matches if m.rule.id == "W3515"]) == 1

    def test_external_target_is_a_warning(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"}, {"KmsMasterKeyId": "alias/dst-key"}
        )
        template["Resources"]["SrcQueue"]["Properties"]["RedrivePolicy"] = {
            "deadLetterTargetArn": "arn:aws:sqs:us-east-1:123456789012:dlq"
        }
        matches = _run(template, _audit_config())
        assert [m for m in matches if m.rule.id == "E3515"] == []
        assert len([m for m in matches if m.rule.id == "W3515"]) == 1

    def test_no_value_redrive_policy_skips_group(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
            conditions={"IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]}},
        )
        template["Resources"]["SrcQueue"]["Properties"]["RedrivePolicy"] = {
            "Fn::If": [
                "IsEnabled",
                {"deadLetterTargetArn": {"Fn::GetAtt": "DstQueue.Arn"}},
                {"Ref": "AWS::NoValue"},
            ]
        }
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "Enabled='true'" in errors[0].message

    def test_fn_if_in_key_properties(self):
        template = _redrive_template(
            {"KmsMasterKeyId": {"Fn::If": ["IsA", "alias/a", "alias/b"]}},
            {"KmsMasterKeyId": {"Fn::If": ["IsA", "alias/a", "alias/c"]}},
            parameters={"Mode": {"Type": "String", "AllowedValues": ["a", "b"]}},
            conditions={"IsA": {"Fn::Equals": [{"Ref": "Mode"}, "a"]}},
        )
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "Mode='b'" in errors[0].message

    def test_key_from_parameter_ref(self):
        template = _redrive_template(
            {"KmsMasterKeyId": {"Ref": "KeyId"}},
            {"KmsMasterKeyId": "alias/x"},
            parameters={
                "KeyId": {"Type": "String", "AllowedValues": ["alias/x", "alias/y"]}
            },
        )
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "KeyId='alias/y'" in errors[0].message

    def test_condition_logic_and_references(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "P1": {"Type": "String", "AllowedValues": ["x", "z"]},
                "P2": {"Type": "String", "AllowedValues": ["y", "z"]},
            },
            conditions={
                "A": {"Fn::Equals": [{"Ref": "P1"}, "x"]},
                "B": {"Fn::Equals": [{"Ref": "P2"}, "y"]},
                "Both": {"Fn::And": [{"Condition": "A"}, {"Condition": "B"}]},
            },
            source_condition="Both",
            target_condition="Both",
        )
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 1
        assert "P1='x'" in errors[0].message
        assert "P2='y'" in errors[0].message

    def test_irrelevant_parameters_keep_conclusions(self, enabled_template):
        enabled_template["Parameters"]["LogLevel"] = {
            "Type": "String",
            "AllowedValues": ["debug", "info"],
        }
        base = _run(enabled_template, _audit_config())
        pinned = _run(
            enabled_template,
            _audit_config(
                parameters=[ParameterSet(source=None, parameters={"LogLevel": "debug"})]
            ),
        )
        base_errors = [m.message for m in base if m.rule.id == "E3515"]
        pinned_errors = [m.message for m in pinned if m.rule.id == "E3515"]
        assert base_errors == pinned_errors
        assert "LogLevel" not in pinned_errors[0]

    def test_pinned_parameter_fixes_the_group(self, enabled_template):
        # pinning Enabled=false removes the violating group
        matches = _run(
            enabled_template,
            _audit_config(
                parameters=[ParameterSet(source=None, parameters={"Enabled": "false"})]
            ),
        )
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []
        # pinning Enabled=true keeps exactly the violating group
        matches = _run(
            enabled_template,
            _audit_config(
                parameters=[ParameterSet(source=None, parameters={"Enabled": "true"})]
            ),
        )
        assert len([m for m in matches if m.rule.id == "E3515"]) == 1

    def test_at_most_one_finding_per_code_and_path(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "P1": {"Type": "String", "AllowedValues": ["x", "y"]},
                "P2": {"Type": "String", "AllowedValues": ["x", "y"]},
            },
            conditions={
                "A": {"Fn::Equals": [{"Ref": "P1"}, "x"]},
                "B": {"Fn::Equals": [{"Ref": "P2"}, "x"]},
            },
            source_condition="A",
            target_condition="B",
        )
        matches = _run(template, _audit_config())
        assert len([m for m in matches if m.rule.id == "E3515"]) <= 1
        assert len([m for m in matches if m.rule.id == "W3515"]) <= 1

    def test_unresolvable_condition_is_shared_within_a_group(self):
        # the same unexplainable condition drives both keys, so they can
        # never differ inside one group of parameter values
        template = _redrive_template(
            {"KmsMasterKeyId": {"Fn::If": ["IsNotProd", "alias/a", "alias/b"]}},
            {"KmsMasterKeyId": {"Fn::If": ["IsNotProd", "alias/a", "alias/b"]}},
            parameters={"Environment": {"Type": "String"}},
            conditions={
                "IsNotProd": {
                    "Fn::Not": [{"Fn::Equals": [{"Ref": "Environment"}, "prod"]}]
                }
            },
        )
        assert _run(template, _audit_config()) == []

    def test_error_and_warning_can_coexist(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/a"},
            {"KmsMasterKeyId": "alias/b"},
            parameters={
                "Mode": {"Type": "String", "AllowedValues": ["x", "y"]},
                "Environment": {"Type": "String"},
            },
            conditions={
                "IsX": {"Fn::Equals": [{"Ref": "Mode"}, "x"]},
                "IsNotProd": {
                    "Fn::Not": [{"Fn::Equals": [{"Ref": "Environment"}, "prod"]}]
                },
                "DstExists": {
                    "Fn::Or": [{"Condition": "IsX"}, {"Condition": "IsNotProd"}]
                },
            },
            target_condition="DstExists",
        )
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        warnings = [m for m in matches if m.rule.id == "W3515"]
        assert len(errors) == 1
        assert "Mode='x'" in errors[0].message
        assert len(warnings) == 1
        assert "Mode='y'" in warnings[0].message

    def test_no_state_between_runs(self, enabled_template):
        rules = _rules()
        first = list(
            _run_template("test.yaml", enabled_template, _audit_config(), rules)
        )
        assert len([m for m in first if m.rule.id == "E3515"]) == 1
        # a second run with the switch off must not see previous results
        second = list(
            _run_template("test.yaml", enabled_template, ConfigMixIn(), rules)
        )
        assert [m for m in second if m.rule.id in ("E3515", "W3515")] == []


class TestQueueDLQAudit:
    def _validate(self, rule, template, source="SrcQueue"):
        cfn = Template("", template, ["us-east-1"])
        context = create_context_for_template(cfn).evolve(
            path=Path(
                path=deque(["Resources", source, "Properties"]),
                value_path=deque(),
                cfn_path=deque(),
            ),
            functions=FUNCTIONS,
        )
        validator = CfnTemplateValidator({}).extend(validators={})(
            context=context,
            cfn=cfn,
            schema={},
        )
        instance = template["Resources"][source]["Properties"]
        return list(rule.validate(validator, "", instance, {}))

    def _mismatch_template(self):
        return _redrive_template(
            {"FifoQueue": True},
            {},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
            conditions={"IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]}},
            source_condition="IsEnabled",
            target_condition="IsEnabled",
        )

    def test_fifo_mismatch_when_both_present(self):
        rule = QueueDLQ()
        rule.configure_run(_audit_config())
        errors = self._validate(rule, self._mismatch_template())
        assert len(errors) == 1
        assert errors[0].rule == rule
        assert "'FIFO'" in errors[0].message
        assert "'standard'" in errors[0].message

    def test_fifo_not_compared_when_never_both_present(self):
        template = _redrive_template(
            {"FifoQueue": True},
            {},
            parameters={"Mode": {"Type": "String", "AllowedValues": ["a", "b"]}},
            conditions={
                "IsA": {"Fn::Equals": [{"Ref": "Mode"}, "a"]},
                "IsB": {"Fn::Equals": [{"Ref": "Mode"}, "b"]},
            },
            source_condition="IsA",
            target_condition="IsB",
        )
        # with the audit on the queues are never present in the same group
        rule = QueueDLQ()
        rule.configure_run(_audit_config())
        assert self._validate(rule, template) == []
        # without the audit the old behavior is unchanged
        rule = QueueDLQ()
        rule.configure_run(ConfigMixIn())
        assert len(self._validate(rule, template)) == 1

    def test_fifo_from_parameter_ref(self):
        template = _redrive_template(
            {"FifoQueue": {"Ref": "Fifo"}},
            {},
            parameters={
                "Fifo": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
        )
        # the source is FIFO in the group Fifo='true' and standard otherwise
        rule = QueueDLQ()
        rule.configure_run(_audit_config())
        assert len(self._validate(rule, template)) == 1
        # pinning Fifo=false leaves no group in which the types differ
        rule = QueueDLQ()
        rule.configure_run(
            _audit_config(
                parameters=[ParameterSet(source=None, parameters={"Fifo": "false"})]
            )
        )
        assert self._validate(rule, template) == []


class TestRelationshipConditionsAudit:
    def test_absent_target_reported_with_parameters(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
            conditions={"IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]}},
            target_condition="IsEnabled",
        )
        matches = _run(template, _audit_config())
        warnings = [m for m in matches if m.rule.id == "W1001"]
        assert len(warnings) == 1
        assert "Enabled='false'" in warnings[0].message
        assert "DstQueue" in warnings[0].message

    def test_present_target_not_reported(self):
        template = _redrive_template(
            {"KmsMasterKeyId": "alias/src-key"},
            {"KmsMasterKeyId": "alias/dst-key"},
            parameters={
                "Enabled": {"Type": "String", "AllowedValues": ["true", "false"]}
            },
            conditions={"IsEnabled": {"Fn::Equals": [{"Ref": "Enabled"}, "true"]}},
            source_condition="IsEnabled",
            target_condition="IsEnabled",
        )
        matches = _run(template, _audit_config())
        assert [m for m in matches if m.rule.id == "W1001"] == []


class TestSamConditionsFixture:
    """The conditional queues of test/fixtures/templates/issues/
    sam_w_conditions.yaml used as the audit example."""

    filename = "test/fixtures/templates/issues/sam_w_conditions.yaml"

    def _template(self):
        return cfnlint.decode.cfn_yaml.load(self.filename)

    def test_fixture_is_clean(self):
        matches = _run(self._template(), _audit_config())
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []

    def test_fixture_is_clean_with_pinned_parameters(self):
        matches = _run(
            self._template(),
            _audit_config(
                parameters=[
                    ParameterSet(
                        source=None,
                        parameters={"VmdEnabled": "true", "DmdEnabled": "true"},
                    )
                ]
            ),
        )
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []

    def test_fixture_with_mismatched_dlq_keys(self):
        template = self._template()
        for name in ("VmdEventsDeadLetterQueue", "DmdEventsDeadLetterQueue"):
            template["Resources"][name]["Properties"]["KmsMasterKeyId"] = (
                "alias/dlq-key"
            )
        matches = _run(template, _audit_config())
        errors = [m for m in matches if m.rule.id == "E3515"]
        assert len(errors) == 2
        messages = " ".join(m.message for m in errors)
        assert "VmdEnabled='true'" in messages
        assert "DmdEnabled='true'" in messages
        for match in errors:
            assert match.path[-1] == "deadLetterTargetArn"


class TestCli:
    """End to end runs of cfn-lint --sqs-redrive-key-audit"""

    filename = "test/fixtures/templates/issues/sam_w_conditions.yaml"

    def _cli_matches(self, args):
        from cfnlint.runner import Runner

        config = ConfigMixIn(args)
        return list(Runner(config).run())

    def test_cli_fixture_clean(self):
        matches = self._cli_matches(["--sqs-redrive-key-audit", "-t", self.filename])
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []

    def test_cli_fixture_clean_with_parameters(self):
        matches = self._cli_matches(
            [
                "--sqs-redrive-key-audit",
                "-t",
                self.filename,
                "--parameters",
                "VmdEnabled=true",
                "DmdEnabled=true",
            ]
        )
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []

    def test_cli_without_flag_is_quiet(self):
        matches = self._cli_matches(["-t", self.filename])
        assert [m for m in matches if m.rule.id in ("E3515", "W3515")] == []
