"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cfnlint._typing import RuleMatches
from cfnlint.context.parameters import ParameterSet
from cfnlint.rules import CloudFormationLintRule, RuleMatch
from cfnlint.rules.helpers.sqs_redrive_audit import (
    ABSENT,
    EdgeResult,
    RedriveEdge,
    SqsRedriveAuditor,
)
from cfnlint.template import Template

if TYPE_CHECKING:
    from cfnlint.config import ConfigMixIn


def _parameters_text(group: dict[str, str] | None) -> str:
    if not group:
        return ""
    parameters = ", ".join(f"{key}={value!r}" for key, value in sorted(group.items()))
    return f" when parameters {parameters}"


def _violation_text(edge: RedriveEdge, result: EdgeResult) -> str:
    detail = result.proven_detail
    if detail is None:
        return (
            f"KmsMasterKeyId does not match between queue {edge.source!r} "
            "and its dead-letter queue"
        )
    target = detail.target or "the dead-letter queue"
    if detail.source_key is ABSENT or detail.source_key == "":
        return f"KmsMasterKeyId is missing or empty on queue {edge.source!r}"
    if detail.target_key is ABSENT or detail.target_key == "":
        return f"KmsMasterKeyId is missing or empty on dead-letter queue {target!r}"
    return (
        f"KmsMasterKeyId {detail.source_key!r} on queue {edge.source!r} does not "
        f"match {detail.target_key!r} on dead-letter queue {target!r}"
    )


class QueueRedriveKeyAudit(CloudFormationLintRule):
    """Check that an SQS queue and its dead-letter queue use the same KMS key"""

    id = "E3515"
    shortdesc = "Validate SQS queues and their dead-letter queues use the same KMS key"
    description = (
        "When an SQS queue redrives messages to a dead-letter queue both "
        "queues have to use the same KmsMasterKeyId. This audit evaluates "
        "every group of parameter values (parameters pinned with "
        "--parameters are fixed, the others range over their AllowedValues) "
        "and reports an error when a key violation is certain for that "
        "group no matter how the unresolved conditions evaluate. Enable "
        "with --sqs-redrive-key-audit."
    )
    source_url = "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html"
    tags = ["resources", "sqs"]
    child_rules = {"W3515": None}

    def __init__(self) -> None:
        super().__init__()
        self._sqs_redrive_key_audit = False
        self._parameter_sets: list[ParameterSet] = []

    def configure_run(self, config: "ConfigMixIn") -> None:
        self._sqs_redrive_key_audit = bool(
            getattr(config, "sqs_redrive_key_audit", False)
        )
        self._parameter_sets = list(getattr(config, "parameters", None) or [])

    def match(self, cfn: Template) -> RuleMatches:
        matches: RuleMatches = []
        if not self._sqs_redrive_key_audit:
            return matches

        auditor = SqsRedriveAuditor(cfn, self._parameter_sets)
        for edge in auditor.edges():
            result = auditor.audit_edge(edge)
            if result.proven_group is not None:
                message = _violation_text(edge, result) + _parameters_text(
                    result.proven_group
                )
                matches.append(RuleMatch(edge.path, message))
            if result.has_warning:
                warning = self.child_rules.get("W3515")
                if warning is not None:
                    message = (
                        f"Can't verify that KmsMasterKeyId on queue "
                        f"{edge.source!r} matches its dead-letter queue for "
                        f"every parameter and condition combination"
                    ) + _parameters_text(result.warning_group)
                    matches.append(RuleMatch(edge.path, message, rule=warning))
        return matches


class QueueRedriveKeyAuditWarning(CloudFormationLintRule):
    """Warn when the KMS key consistency of an SQS redrive cannot be verified"""

    id = "W3515"
    shortdesc = "Warn when an SQS dead-letter queue key match cannot be verified"
    description = (
        "When an SQS queue redrives messages to a dead-letter queue both "
        "queues have to use the same KmsMasterKeyId. This warning is "
        "reported for the parameter and condition combinations in which a "
        "key violation is still possible but cannot be verified. Enable "
        "with --sqs-redrive-key-audit."
    )
    source_url = "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html"
    tags = ["resources", "sqs"]

    def match(self, cfn: Template) -> RuleMatches:
        # all the work is done by the parent rule E3515
        return []
