"""
Provenance aware redaction of NoEcho parameter values.

A String parameter with ``NoEcho`` set to the boolean ``true`` or one of the
strings ``"true"``, ``"True"`` and ``"TRUE"`` is treated as sensitive: the
values it resolves to from ``Default``, ``AllowedValues`` or the
``--parameters`` / parameter file input must never be written into a
diagnostic message.

The redaction in this module is *provenance based*.  Given the template
expression that produced a displayed value (for example the key expression
of a ``Fn::FindInMap`` lookup or the ``Ref`` target of a resolved function)
:meth:`NoEchoRedactor.expression_uses_protected` traces whether the value
actually originates from a protected parameter.  Text that happens to be
identical to a protected value but is written as a literal, or that comes
from an unprotected parameter, is therefore left untouched.

The module is intentionally stateless apart from the set of protected
parameter names of a single lint run, so linting templates sequentially or
in parallel can never leak redaction state between runs.
"""

from __future__ import annotations

from typing import Any, Iterable

from cfnlint.helpers import REGEX_SUB_PARAMETERS, is_function

#: Replacement shown in place of a protected value occurrence.
REDACTED = "[redacted]"

#: The string spellings accepted for a String parameter's NoEcho attribute
#: in addition to the YAML/JSON boolean ``true``.
NO_ECHO_TRUE_STRINGS = frozenset({"true", "True", "TRUE"})


def is_noecho_enabled(value: Any) -> bool:
    """Return whether a ``NoEcho`` attribute value enables protection.

    Only the boolean ``True`` and the exact strings ``"true"``, ``"True"``
    and ``"TRUE"`` are recognised, matching the CloudFormation behaviour
    called out for String parameters.
    """
    return value is True or (isinstance(value, str) and value in NO_ECHO_TRUE_STRINGS)


def _iter_sub_variables(template: str) -> Iterable[str]:
    for match in REGEX_SUB_PARAMETERS.findall(template):
        yield match.strip()


def _sub_template_uses_protected(
    template: Any,
    mapping: dict[str, Any] | None,
    protected_names: frozenset[str],
) -> bool:
    if not isinstance(template, str):
        return False

    for variable in _iter_sub_variables(template):
        # Dotted variables reference resource attributes (Fn::GetAtt style)
        # rather than a plain parameter value.
        if "." in variable:
            continue

        if mapping is not None and variable in mapping:
            # A replacement mapping supplies the actual value; follow its
            # provenance instead of assuming the variable is a Ref.
            if expression_uses_protected(mapping[variable], protected_names):
                return True
        elif variable in protected_names:
            # Without a replacement mapping the Sub variable is implicitly
            # a Ref to the parameter of that name.
            return True

    return False


def expression_uses_protected(expression: Any, protected_names: frozenset[str]) -> bool:
    """Trace a template expression to a protected NoEcho parameter.

    Returns ``True`` when the value represented by ``expression`` (and hence
    any rendered occurrence derived from it) originates from a protected
    String NoEcho parameter.  Plain literals and unprotected references
    return ``False`` even when their rendered text equals a protected value.
    """
    if not protected_names:
        return False

    if isinstance(expression, str):
        # A bare string is a literal template value.  Interpolation only
        # happens inside an explicit Fn::Sub expression.
        return False

    if isinstance(expression, list):
        return any(
            expression_uses_protected(item, protected_names) for item in expression
        )

    if not isinstance(expression, dict):
        return False

    function_key, function_value = is_function(expression)
    if function_key is None:
        # A plain object (for example a Fn::Sub replacement mapping) can
        # still contain nested expressions.
        return any(
            expression_uses_protected(value, protected_names)
            for value in expression.values()
        )

    if function_key == "Ref":
        return isinstance(function_value, str) and function_value in protected_names

    if function_key == "Fn::Sub":
        if isinstance(function_value, str):
            return _sub_template_uses_protected(function_value, None, protected_names)
        if isinstance(function_value, list) and len(function_value) == 2:
            template, mapping = function_value
            if isinstance(mapping, dict):
                return _sub_template_uses_protected(template, mapping, protected_names)
        return False

    # Other intrinsic functions (Fn::Join, Fn::Select, Fn::If, nested
    # Fn::FindInMap, ...) carry their arguments in the function value.
    return expression_uses_protected(function_value, protected_names)


class NoEchoRedactor:
    """Per-run policy deciding which rendered occurrences must be redacted."""

    def __init__(self, context: Any | None = None) -> None:
        protected_names: set[str] = set()
        parameters = (
            getattr(context, "parameters", None) if context is not None else None
        )
        if isinstance(parameters, dict):
            for name, parameter in parameters.items():
                parameter_type = getattr(parameter, "type", None)
                no_echo = getattr(parameter, "no_echo", False)
                if isinstance(name, str) and parameter_type == "String" and no_echo:
                    protected_names.add(name)
        self._protected_names = frozenset(protected_names)

    @property
    def protected_names(self) -> frozenset[str]:
        return self._protected_names

    def is_protected_name(self, name: Any) -> bool:
        return isinstance(name, str) and name in self._protected_names

    def expression_uses_protected(self, expression: Any) -> bool:
        return expression_uses_protected(expression, self._protected_names)

    def render(self, value: Any, expression: Any = None) -> str:
        """Render ``value`` for inclusion in a message.

        The callers normally embed the result with ``!r`` (for example
        ``f"{key!r}"``).  When ``expression`` traces to a protected
        parameter the complete rendered occurrence, including the repr
        quotes, is replaced by the bare :data:`REDACTED` marker.  Otherwise
        the standard ``repr(value)`` is returned.
        """
        if expression is not None and self.expression_uses_protected(expression):
            return REDACTED
        return repr(value)
