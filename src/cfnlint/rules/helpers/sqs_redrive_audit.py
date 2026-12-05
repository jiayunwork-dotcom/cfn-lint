"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

import itertools
from typing import Any, Iterator, NamedTuple

from cfnlint.context.parameters import ParameterSet
from cfnlint.helpers import is_function
from cfnlint.template import Template

# Bounds to keep the audit finite.  A group of parameter values with more
# unexplainable conditions than this can not be fully verified.
_MAX_GROUPS = 256
_MAX_UNRESOLVED_CONDITIONS = 7

# Branch outcomes
_OUTCOME_OK = "ok"
_OUTCOME_VIOLATION = "violation"
_OUTCOME_UNKNOWN = "unknown"
_OUTCOME_ABSENT_TARGET = "absent_target"

# Sentinel for a value that is absent (missing or {"Ref": "AWS::NoValue"})
ABSENT = object()
# Sentinel for a value that cannot be resolved
UNKNOWN = object()


def _to_cfn_string(value: Any) -> str | None:
    """Normalize a scalar to the string CloudFormation compares against."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return None


def _condition_names_in(node: Any) -> set[str]:
    """Collect the names of every condition used by Fn::If inside a node."""
    names: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "Fn::If" and isinstance(value, list) and value:
                if isinstance(value[0], str):
                    names.add(value[0])
            names |= _condition_names_in(value)
    elif isinstance(node, list):
        for item in node:
            names |= _condition_names_in(item)
    return names


def _ref_parameters_in(node: Any, parameters: dict[str, Any]) -> set[str]:
    """Collect template parameter names referenced by Ref inside a node."""
    names: set[str] = set()
    if isinstance(node, dict):
        key, value = is_function(node)
        if key == "Ref" and isinstance(value, str) and value in parameters:
            names.add(value)
        for item in node.values():
            names |= _ref_parameters_in(item, parameters)
    elif isinstance(node, list):
        for item in node:
            names |= _ref_parameters_in(item, parameters)
    return names


def _find_redrive_policies(node: Any) -> Iterator[Any]:
    """Yield every RedrivePolicy value inside a fragment, even behind Fn::If."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "RedrivePolicy":
                yield value
            else:
                yield from _find_redrive_policies(value)
    elif isinstance(node, list):
        for item in node:
            yield from _find_redrive_policies(item)


def _getatt_targets(node: Any) -> set[str]:
    """Collect resource names referenced by Fn::GetAtt inside a node."""
    names: set[str] = set()
    if isinstance(node, dict):
        key, value = is_function(node)
        if key == "Fn::GetAtt":
            if isinstance(value, str):
                parts = value.split(".")
                if len(parts) == 2 and parts[1] == "Arn":
                    names.add(parts[0])
            elif (
                isinstance(value, list)
                and len(value) == 2
                and isinstance(value[0], str)
                and value[1] == "Arn"
            ):
                names.add(value[0])
        for item in node.values():
            names |= _getatt_targets(item)
    elif isinstance(node, list):
        for item in node:
            names |= _getatt_targets(item)
    return names


def _parse_getatt(node: Any) -> str | None:
    """Return the resource name of an Fn::GetAtt Queue.Arn target, if any."""
    key, value = is_function(node)
    if key != "Fn::GetAtt":
        return None
    if isinstance(value, str):
        parts = value.split(".")
        if len(parts) == 2 and parts[1] == "Arn":
            return parts[0]
        return None
    if (
        isinstance(value, list)
        and len(value) == 2
        and isinstance(value[0], str)
        and value[1] == "Arn"
    ):
        return value[0]
    return None


def _resolve_if(node: Any, condition_value) -> Any:
    """Resolve Fn::If selections and Ref AWS::NoValue inside a fragment.

    Returns the resolved fragment or the ABSENT sentinel.  Any other
    function is left in place with its arguments cleaned up.
    """
    if isinstance(node, dict):
        key, value = is_function(node)
        if key == "Fn::If":
            if (
                isinstance(value, list)
                and len(value) == 3
                and isinstance(value[0], str)
            ):
                if condition_value(value[0]):
                    return _resolve_if(value[1], condition_value)
                return _resolve_if(value[2], condition_value)
            return node
        if key == "Ref" and value == "AWS::NoValue":
            return ABSENT
        result_dict = {}
        for k, v in node.items():
            resolved = _resolve_if(v, condition_value)
            if resolved is not ABSENT:
                result_dict[k] = resolved
        return result_dict
    if isinstance(node, list):
        result_list = []
        for item in node:
            resolved = _resolve_if(item, condition_value)
            if resolved is not ABSENT:
                result_list.append(resolved)
        return result_list
    return node


class _ConditionEvaluator:
    """Evaluate the named conditions of a template for one group of
    parameter values.

    A condition is explainable (True/False) when it is built from
    Fn::Equals between strings and parameter Refs, references to other
    explainable conditions and Fn::And/Fn::Or/Fn::Not.  Anything else
    makes the condition unexplainable (None); callers then treat the
    condition name as one boolean variable that keeps the same value
    everywhere inside the group.
    """

    def __init__(self, definitions: dict[str, Any], values: dict[str, str]) -> None:
        self._definitions = definitions
        self._values = values
        self._cache: dict[str, bool | None] = {}

    def evaluate(self, name: str) -> bool | None:
        if name in self._cache:
            return self._cache[name]
        # a condition being evaluated is provisionally unexplainable so
        # circular references resolve to unexplainable as well
        self._cache[name] = None
        self._cache[name] = self._evaluate_node(self._definitions.get(name))
        return self._cache[name]

    def _evaluate_node(self, node: Any) -> bool | None:
        if not isinstance(node, dict) or len(node) != 1:
            return None
        key = next(iter(node))
        value = node[key]
        if key == "Fn::Equals":
            return self._evaluate_equals(value)
        if key == "Condition":
            if not isinstance(value, str):
                return None
            return self.evaluate(value)
        if key == "Fn::And":
            if not isinstance(value, list) or not value:
                return None
            results = [self._evaluate_node(item) for item in value]
            if False in results:
                return False
            if None in results:
                return None
            return True
        if key == "Fn::Or":
            if not isinstance(value, list) or not value:
                return None
            results = [self._evaluate_node(item) for item in value]
            if True in results:
                return True
            if None in results:
                return None
            return False
        if key == "Fn::Not":
            if not isinstance(value, list) or len(value) != 1:
                return None
            result = self._evaluate_node(value[0])
            if result is None:
                return None
            return not result
        return None

    def _evaluate_equals(self, value: Any) -> bool | None:
        if not isinstance(value, list) or len(value) != 2:
            return None
        left = self._evaluate_operand(value[0])
        right = self._evaluate_operand(value[1])
        if left is None or right is None:
            return None
        return left == right

    def _evaluate_operand(self, value: Any) -> str | None:
        if isinstance(value, dict):
            key, ref = is_function(value)
            if key != "Ref" or not isinstance(ref, str):
                return None
            return self._values.get(ref)
        return _to_cfn_string(value)


class RedriveEdge(NamedTuple):
    """A source queue and the dead-letter queues it may forward to."""

    source: str
    targets: tuple[str, ...]
    path: list


class BranchResult(NamedTuple):
    """The outcome of one group of parameter values and one assignment of
    the unexplainable conditions."""

    outcome: str
    target: str | None = None
    source_key: Any = None
    target_key: Any = None
    fifo_mismatch: bool = False
    source_fifo: str | None = None
    target_fifo: str | None = None


class EdgeResult:
    """Aggregated audit results for one redrive edge."""

    def __init__(self) -> None:
        # first group of parameter values in which every assignment of the
        # unresolved conditions is a definite key violation
        self.proven_group: dict[str, str] | None = None
        self.proven_detail: BranchResult | None = None
        # any branch that may still be a violation but cannot be verified
        self.has_warning: bool = False
        self.warning_group: dict[str, str] | None = None
        # any branch in which the target is referenced but absent
        self.absent_target_group: dict[str, str] | None = None
        # any branch in which both queues exist with different FIFO types
        self.fifo_mismatch: BranchResult | None = None
        self.fifo_group: dict[str, str] | None = None


class SqsRedriveAuditor:
    """Audit SQS redrive policies across groups of parameter values.

    Parameters pinned with --parameters are fixed, every other parameter
    ranges over all the strings of its AllowedValues (a Default does not
    narrow the range).  The same group of values is applied to the
    resource Conditions of both queues and to the Fn::If selections in
    RedrivePolicy and the queue properties.
    """

    def __init__(
        self, cfn: Template, parameter_sets: list[ParameterSet] | None = None
    ) -> None:
        self._cfn = cfn
        template = cfn.template if isinstance(cfn.template, dict) else {}
        resources = template.get("Resources", {})
        self._resources = resources if isinstance(resources, dict) else {}
        conditions = template.get("Conditions", {})
        self._conditions = conditions if isinstance(conditions, dict) else {}
        parameters = template.get("Parameters", {})
        self._parameters = parameters if isinstance(parameters, dict) else {}
        self._pinned = self._pinned_values(parameter_sets or [])

    @staticmethod
    def _pinned_values(parameter_sets: list[ParameterSet]) -> list[dict[str, str]]:
        results = []
        for parameter_set in parameter_sets:
            parameters = getattr(parameter_set, "parameters", None) or {}
            pinned = {}
            for key, value in parameters.items():
                cfn_string = _to_cfn_string(value)
                if cfn_string is not None:
                    pinned[key] = cfn_string
            results.append(pinned)
        return results or [{}]

    def edges(self) -> Iterator[RedriveEdge]:
        """Yield one edge for every SQS queue with a RedrivePolicy."""
        for name, resource in self._resources.items():
            if not isinstance(resource, dict):
                continue
            if resource.get("Type") != "AWS::SQS::Queue":
                continue
            properties = resource.get("Properties", {})
            if not isinstance(properties, dict):
                continue
            policies = list(_find_redrive_policies(properties))
            if not policies:
                continue
            targets: set[str] = set()
            for policy in policies:
                targets |= _getatt_targets(policy)
            yield RedriveEdge(
                source=name,
                targets=tuple(sorted(targets)),
                path=[
                    "Resources",
                    name,
                    "Properties",
                    "RedrivePolicy",
                    "deadLetterTargetArn",
                ],
            )

    def audit_edge(self, edge: RedriveEdge) -> EdgeResult:
        """Audit one edge over every group of parameter values."""
        result = EdgeResult()
        condition_names = self._relevant_condition_names(edge)
        parameters = self._relevant_parameters(edge, condition_names)
        if self._group_count(parameters) > _MAX_GROUPS:
            # more groups than can be verified
            result.has_warning = True
        for group in self._groups(parameters):
            evaluator = _ConditionEvaluator(self._conditions, group)
            unresolved = sorted(
                name for name in condition_names if evaluator.evaluate(name) is None
            )
            if len(unresolved) > _MAX_UNRESOLVED_CONDITIONS:
                # too many unexplainable conditions to enumerate
                result.has_warning = True
                if result.warning_group is None:
                    result.warning_group = group
                continue
            branches = []
            for options in itertools.product([True, False], repeat=len(unresolved)):
                assignment = dict(zip(unresolved, options))
                branches.append(
                    self._evaluate_branch(edge, evaluator, assignment, group)
                )
            outcomes = {branch.outcome for branch in branches}
            if outcomes == {_OUTCOME_VIOLATION}:
                # every way the unresolved conditions can go is a
                # definite key violation for this group
                if result.proven_group is None:
                    result.proven_group = group
                    result.proven_detail = branches[0]
            elif outcomes & {_OUTCOME_VIOLATION, _OUTCOME_UNKNOWN}:
                result.has_warning = True
                if result.warning_group is None:
                    result.warning_group = group
            for branch in branches:
                if (
                    branch.outcome == _OUTCOME_ABSENT_TARGET
                    and result.absent_target_group is None
                ):
                    result.absent_target_group = group
                if branch.fifo_mismatch and result.fifo_mismatch is None:
                    result.fifo_mismatch = branch
                    result.fifo_group = group
        return result

    def _allowed_values(self, name: str) -> list[str] | None:
        parameter = self._parameters.get(name)
        if not isinstance(parameter, dict):
            return None
        allowed = parameter.get("AllowedValues")
        if not isinstance(allowed, list):
            return None
        values = []
        for value in allowed:
            cfn_string = _to_cfn_string(value)
            if cfn_string is not None and cfn_string not in values:
                values.append(cfn_string)
        return values or None

    def _group_count(self, parameters: set[str]) -> int:
        total = 0
        for pinned in self._pinned:
            count = 1
            for name in parameters:
                if name in pinned:
                    continue
                allowed = self._allowed_values(name)
                if allowed:
                    count *= len(allowed)
            total += count
        return total

    def _groups(self, parameters: set[str]) -> Iterator[dict[str, str]]:
        """Yield the groups of parameter values to evaluate.

        Values pinned with --parameters are fixed, the remaining
        parameters range over every string of their AllowedValues.
        """
        yielded = 0
        for pinned in self._pinned:
            choices: dict[str, list[str]] = {}
            for name in sorted(parameters):
                if name in pinned:
                    choices[name] = [pinned[name]]
                else:
                    allowed = self._allowed_values(name)
                    if allowed:
                        choices[name] = allowed
            keys = list(choices)
            for combination in itertools.product(*(choices[key] for key in keys)):
                yield dict(zip(keys, combination))
                yielded += 1
                if yielded >= _MAX_GROUPS:
                    return

    def _relevant_condition_names(self, edge: RedriveEdge) -> set[str]:
        names: set[str] = set()
        resources = [self._resources.get(edge.source, {})] + [
            self._resources.get(target, {}) for target in edge.targets
        ]
        for resource in resources:
            if not isinstance(resource, dict):
                continue
            if resource.get("Type") != "AWS::SQS::Queue":
                continue
            condition = resource.get("Condition")
            if isinstance(condition, str):
                names.add(condition)
            names |= _condition_names_in(resource.get("Properties", {}))
        return names

    def _relevant_parameters(
        self, edge: RedriveEdge, condition_names: set[str]
    ) -> set[str]:
        parameters: set[str] = set()
        for name in condition_names:
            parameters |= self._parameters_in_condition(name, set())
        nodes: list[Any] = []
        source = self._resources.get(edge.source, {})
        if isinstance(source, dict):
            properties = source.get("Properties", {})
            if isinstance(properties, dict):
                nodes.extend(_find_redrive_policies(properties))
                nodes.append(properties.get("KmsMasterKeyId"))
                nodes.append(properties.get("FifoQueue"))
        for target in edge.targets:
            resource = self._resources.get(target, {})
            if not isinstance(resource, dict):
                continue
            if resource.get("Type") != "AWS::SQS::Queue":
                continue
            properties = resource.get("Properties", {})
            if isinstance(properties, dict):
                nodes.append(properties.get("KmsMasterKeyId"))
                nodes.append(properties.get("FifoQueue"))
        for node in nodes:
            parameters |= _ref_parameters_in(node, self._parameters)
        return parameters

    def _parameters_in_condition(self, name: str, seen: set[str]) -> set[str]:
        if name in seen:
            return set()
        seen = seen | {name}
        parameters = set(
            _ref_parameters_in(self._conditions.get(name), self._parameters)
        )
        for child in self._condition_references_in(self._conditions.get(name)):
            parameters |= self._parameters_in_condition(child, seen)
        return parameters

    def _condition_references_in(self, node: Any) -> set[str]:
        names: set[str] = set()
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "Condition" and isinstance(value, str):
                    names.add(value)
                else:
                    names |= self._condition_references_in(value)
        elif isinstance(node, list):
            for item in node:
                names |= self._condition_references_in(item)
        return names

    def _evaluate_branch(
        self,
        edge: RedriveEdge,
        evaluator: _ConditionEvaluator,
        assignment: dict[str, bool],
        group: dict[str, str],
    ) -> BranchResult:
        def condition_value(name: str) -> bool:
            value = evaluator.evaluate(name)
            if value is None:
                return assignment[name]
            return value

        try:
            source = self._resources.get(edge.source, {})
            if not self._is_present(source, condition_value):
                return BranchResult(outcome=_OUTCOME_OK)
            properties = _resolve_if(source.get("Properties", {}), condition_value)
            if not isinstance(properties, dict):
                return BranchResult(outcome=_OUTCOME_OK)
            redrive = properties.get("RedrivePolicy", ABSENT)
            if redrive is ABSENT or not isinstance(redrive, dict):
                # no forwarding, no key to compare
                return BranchResult(outcome=_OUTCOME_OK)
            target_arn = redrive.get("deadLetterTargetArn", ABSENT)
            if target_arn is ABSENT:
                return BranchResult(outcome=_OUTCOME_OK)
            target_name = _parse_getatt(target_arn)
            if target_name is None:
                # the target cannot be resolved
                return BranchResult(outcome=_OUTCOME_UNKNOWN)
            target = self._resources.get(target_name)
            if not isinstance(target, dict) or target.get("Type") != "AWS::SQS::Queue":
                return BranchResult(outcome=_OUTCOME_UNKNOWN, target=target_name)
            if not self._is_present(target, condition_value):
                return BranchResult(outcome=_OUTCOME_ABSENT_TARGET, target=target_name)
            target_properties = _resolve_if(
                target.get("Properties", {}), condition_value
            )
            if not isinstance(target_properties, dict):
                target_properties = {}
            source_fifo, target_fifo, fifo_mismatch = self._fifo_mismatch(
                properties, target_properties, group
            )
            source_key = self._resolve_value(
                properties.get("KmsMasterKeyId", ABSENT), group
            )
            target_key = self._resolve_value(
                target_properties.get("KmsMasterKeyId", ABSENT), group
            )
            branch = {
                "target": target_name,
                "source_key": source_key,
                "target_key": target_key,
                "fifo_mismatch": fifo_mismatch,
                "source_fifo": source_fifo,
                "target_fifo": target_fifo,
            }
            if source_key is UNKNOWN or target_key is UNKNOWN:
                return BranchResult(outcome=_OUTCOME_UNKNOWN, **branch)
            if source_key is ABSENT or target_key is ABSENT:
                return BranchResult(outcome=_OUTCOME_VIOLATION, **branch)
            if not isinstance(source_key, str) or not isinstance(target_key, str):
                return BranchResult(outcome=_OUTCOME_UNKNOWN, **branch)
            if not source_key or not target_key:
                return BranchResult(outcome=_OUTCOME_VIOLATION, **branch)
            if source_key != target_key:
                return BranchResult(outcome=_OUTCOME_VIOLATION, **branch)
            return BranchResult(outcome=_OUTCOME_OK, **branch)
        except (KeyError, IndexError, TypeError):
            return BranchResult(outcome=_OUTCOME_UNKNOWN)

    @staticmethod
    def _is_present(resource: Any, condition_value) -> bool:
        if not isinstance(resource, dict):
            return False
        condition = resource.get("Condition")
        if not isinstance(condition, str):
            return True
        return bool(condition_value(condition))

    def _resolve_value(self, node: Any, group: dict[str, str]) -> Any:
        """Resolve a scalar value, ABSENT or UNKNOWN from a fragment that
        has already been cleaned of Fn::If and Ref AWS::NoValue."""
        if node is ABSENT:
            return ABSENT
        if isinstance(node, dict):
            key, value = is_function(node)
            if key == "Ref" and isinstance(value, str):
                if value in group:
                    return group[value]
                return UNKNOWN
            return UNKNOWN
        if isinstance(node, list):
            return UNKNOWN
        return node

    def _fifo_mismatch(
        self, source: dict[str, Any], target: dict[str, Any], group: dict[str, str]
    ) -> tuple[str | None, str | None, bool]:
        source_fifo = self._resolve_fifo(source.get("FifoQueue", ABSENT), group)
        target_fifo = self._resolve_fifo(target.get("FifoQueue", ABSENT), group)
        if source_fifo is UNKNOWN or target_fifo is UNKNOWN:
            return None, None, False
        source_type = "FIFO" if source_fifo else "standard"
        target_type = "FIFO" if target_fifo else "standard"
        return source_type, target_type, source_fifo != target_fifo

    def _resolve_fifo(self, node: Any, group: dict[str, str]) -> Any:
        resolved = self._resolve_value(node, group)
        if resolved is ABSENT:
            # missing FifoQueue is a standard queue
            return False
        if resolved is UNKNOWN:
            return UNKNOWN
        if isinstance(resolved, bool):
            return resolved
        if isinstance(resolved, str):
            return resolved.lower() == "true"
        return UNKNOWN
