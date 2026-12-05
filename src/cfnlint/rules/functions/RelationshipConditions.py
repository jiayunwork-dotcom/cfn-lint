"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cfnlint._typing import RuleMatches
from cfnlint.context.parameters import ParameterSet
from cfnlint.rules import CloudFormationLintRule, RuleMatch
from cfnlint.rules.helpers.sqs_redrive_audit import SqsRedriveAuditor
from cfnlint.template import Template

if TYPE_CHECKING:
    from cfnlint.config import ConfigMixIn


class RelationshipConditions(CloudFormationLintRule):
    """Check if Ref/GetAtt values are available via conditions"""

    id = "W1001"
    shortdesc = "Ref/GetAtt to resource that is available when conditions are applied"
    description = (
        "Check the Conditions that affect a Ref/GetAtt to make sure "
        "the resource being related to is available when there is a resource "
        "condition."
    )
    source_url = "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/intrinsic-function-reference-ref.html"
    tags = ["conditions", "resources", "relationships", "ref", "getatt", "sub"]

    def __init__(self) -> None:
        super().__init__()
        self._sqs_redrive_key_audit = False
        self._parameter_sets: list[ParameterSet] = []

    def configure_run(self, config: "ConfigMixIn") -> None:
        self._sqs_redrive_key_audit = bool(
            getattr(config, "sqs_redrive_key_audit", False)
        )
        self._parameter_sets = list(getattr(config, "parameters", None) or [])

    def _is_sqs_redrive_edge(
        self, cfn: Template, source: str, destination: str, data: dict[str, Any]
    ) -> bool:
        """Check if a graph edge is an SQS dead-letter queue forwarding"""
        if data.get("label") != "GetAtt":
            return False
        source_paths = data.get("source_paths") or []
        if (
            len(source_paths) < 2
            or source_paths[-1] != "deadLetterTargetArn"
            or "RedrivePolicy" not in source_paths
        ):
            return False
        resources = cfn.template.get("Resources", {})
        if not isinstance(resources, dict):
            return False
        for name in (source, destination):
            resource = resources.get(name, {})
            if not isinstance(resource, dict):
                return False
            if resource.get("Type") != "AWS::SQS::Queue":
                return False
        return True

    def match(self, cfn: Template) -> RuleMatches:
        """Check CloudFormation Ref/GetAtt for Conditions"""

        matches: RuleMatches = []
        if cfn.graph is None:
            return matches

        audit_results = {}
        if self._sqs_redrive_key_audit:
            auditor = SqsRedriveAuditor(cfn, self._parameter_sets)
            for redrive_edge in auditor.edges():
                audit_results[redrive_edge.source] = auditor.audit_edge(redrive_edge)

        for edge in cfn.graph.graph.edges.data():
            source, destination, data = edge

            # Depends on is already covered
            if data.get("label") == "DependsOn":
                continue
            # Double check the destination is a in the graph
            if destination not in cfn.graph.graph.nodes:
                continue
            # If the destination isn't a resource it won't matter
            if "Resource" != cfn.graph.graph.nodes[destination]["type"]:
                continue

            path = [
                f"{cfn.graph.graph.nodes[source].get('type')}s",
                source.replace("Output-", ""),
            ] + data["source_paths"]

            if audit_results and self._is_sqs_redrive_edge(
                cfn, source, destination, data
            ):
                # when auditing, this forwarding is only reported when the
                # target is referenced but absent inside the same group of
                # parameter values
                result = audit_results.get(source)
                if result is not None and result.absent_target_group is not None:
                    group = result.absent_target_group
                    if group:
                        parameters = ", ".join(
                            f"{key}={value!r}" for key, value in sorted(group.items())
                        )
                        scenario_text = f"when parameters {parameters} "
                    else:
                        scenario_text = ""
                    message = (
                        f"{data.get('label')} to resource "
                        f"{destination!r} that may not be available "
                        f"{scenario_text}at {'/'.join(map(str, path))}"
                    )
                    matches.append(RuleMatch(path, message))
                continue

            scenarios = cfn.is_resource_available(path, destination)

            for scenario in scenarios:
                # pylint: disable=consider-using-f-string
                scenario_text = " and ".join(
                    [
                        "when condition '%s' is %s" % (k, v)
                        for (k, v) in scenario.items()
                    ]
                )

                message = (
                    f"{data.get('label')} to resource "
                    f"{destination!r} that may not be available "
                    f"{scenario_text} at {'/'.join(map(str, path))}"
                )
                matches.append(RuleMatch(path, message))

        return matches
