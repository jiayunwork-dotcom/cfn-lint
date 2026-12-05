"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cfnlint._typing import RuleMatches
from cfnlint.rules import CloudFormationLintRule, RuleMatch
from cfnlint.rules.helpers.nested_noecho import (
    SENSITIVE,
    UNKNOWN,
    NestedNoEchoAnalyzer,
    NestedStackLoader,
)
from cfnlint.template.template import Template

if TYPE_CHECKING:
    from cfnlint.config import ConfigMixIn


class NestedNoEchoOutputSensitive(CloudFormationLintRule):
    """Report top-level outputs that reach a NoEcho parameter"""

    id = "E2025"
    shortdesc = (
        "Top-level output exposes a NoEcho sensitive value through nested stacks"
    )
    description = (
        "Enabled with --nested-noecho-root DIR. Each top-level Outputs.<Name>.Value "
        "is traced through Refs to declared parameters, every element of Fn::Join "
        "lists and Fn::GetAtt references to AWS::CloudFormation::Stack outputs. "
        "A Ref to a parameter declared with NoEcho: true (at the top level or in a "
        "child instance) is sensitive and reports E2025 at the Value. The message "
        "never contains parameter values."
    )
    source_url = (
        "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/"
        "parameters-section-structure.html"
    )
    tags = ["outputs", "parameters", "nested-stacks"]

    def __init__(self) -> None:
        super().__init__()
        self._nested_noecho_root: str | None = None

    def configure_run(self, config: "ConfigMixIn") -> None:
        self._nested_noecho_root = getattr(config, "nested_noecho_root", None)

    def match(self, cfn: Template) -> RuleMatches:
        if not self._nested_noecho_root:
            return []

        loader = getattr(cfn, "nested_noecho_loader", None)
        if loader is None:
            loader = NestedStackLoader(self._nested_noecho_root)
            cfn.nested_noecho_loader = loader  # type: ignore[attr-defined]

        analyzer = NestedNoEchoAnalyzer(loader, cfn)
        matches: RuleMatches = []
        for output_name, classification in analyzer.analyze_outputs().items():
            if classification & SENSITIVE:
                matches.append(
                    RuleMatch(
                        ["Outputs", output_name, "Value"],
                        (
                            f"Output {output_name!r} traces to a parameter declared "
                            "with NoEcho: true (directly or through a nested stack "
                            "output), so a sensitive value may be exposed by this "
                            "top-level output"
                        ),
                    )
                )
        return matches


class NestedNoEchoOutputUnknown(CloudFormationLintRule):
    """Report top-level outputs whose NoEcho trace cannot be completed"""

    id = "W2025"
    shortdesc = "Top-level output value cannot be fully traced through nested stacks"
    description = (
        "Enabled with --nested-noecho-root DIR. A top-level Outputs.<Name>.Value that "
        "reaches an expression outside the supported Ref/Fn::Join/Fn::GetAtt grammar, "
        "an undeclared parameter or output, or a nested stack instance that is unknown "
        "(URL, non-relative path, path outside the root, ancestor cycle, missing or "
        "non-regular file, unreadable or undecodable template, or a child template "
        "with Transform or Conditions) is reported as W2025 at the Value. The message "
        "never contains parameter values."
    )
    source_url = (
        "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/"
        "parameters-section-structure.html"
    )
    tags = ["outputs", "parameters", "nested-stacks"]

    def __init__(self) -> None:
        super().__init__()
        self._nested_noecho_root: str | None = None

    def configure_run(self, config: "ConfigMixIn") -> None:
        self._nested_noecho_root = getattr(config, "nested_noecho_root", None)

    def match(self, cfn: Template) -> RuleMatches:
        if not self._nested_noecho_root:
            return []

        loader = getattr(cfn, "nested_noecho_loader", None)
        if loader is None:
            loader = NestedStackLoader(self._nested_noecho_root)
            cfn.nested_noecho_loader = loader  # type: ignore[attr-defined]

        analyzer = NestedNoEchoAnalyzer(loader, cfn)
        matches: RuleMatches = []
        for output_name, classification in analyzer.analyze_outputs().items():
            if classification & UNKNOWN:
                matches.append(
                    RuleMatch(
                        ["Outputs", output_name, "Value"],
                        (
                            f"Output {output_name!r} cannot be fully traced through "
                            "the nested stack chain: it references an unsupported "
                            "expression, a missing parameter or output, or an unknown "
                            "nested stack instance"
                        ),
                    )
                )
        return matches
