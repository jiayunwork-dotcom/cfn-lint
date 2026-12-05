"""
Shared resolution and NoEcho propagation analysis for nested stacks.

The ``--nested-noecho-root DIR`` switch enables a static, file-local view of
``AWS::CloudFormation::Stack`` resources.  Every TemplateURL has to be a
literal relative file path that stays inside the root directory; the decoded
template is shared (read at most once per real path per check) between the
E2025/W2025 output rules and the E3043 nested stack parameter checks.

The tracing grammar is intentionally small and matches the command contract:

* a string literal is public;
* ``{"Ref": "Parameter"}`` resolves a parameter declared in the current
  template (top level: ``NoEcho: true`` is sensitive, everything else public;
  a child instance takes the value passed in ``Properties.Parameters`` and
  falls back to the parameter ``Default``);
* ``{"Fn::Join": [separator, [element, ...]]}`` traces every element;
* ``{"Fn::GetAtt": "Child.Outputs.Name"}`` or
  ``{"Fn::GetAtt": ["Child", "Outputs.Name"]}`` follows a nested stack output
  judged per stack instance.

Anything outside that grammar, or a parameter/output/template that cannot be
resolved, is classified as unknown.  A result is a bit mask of
:data:`SENSITIVE` and :data:`UNKNOWN`.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

from cfnlint.decode import decode as cfn_decode

# Classification bit flags.  PUBLIC is the absence of both flags.
PUBLIC = 0
SENSITIVE = 1
UNKNOWN = 2

# Reasons why a nested stack cannot be treated as a known instance.
REASON_NOT_RELATIVE = "not_relative_path"
REASON_OUTSIDE_ROOT = "outside_root"
REASON_ANCESTOR_CYCLE = "ancestor_cycle"
REASON_NOT_FOUND = "not_found"
REASON_NOT_REGULAR_FILE = "not_regular_file"
REASON_UNREADABLE = "unreadable"
REASON_DECODE_FAILED = "decode_failed"
REASON_NOT_MAPPING = "not_mapping"
REASON_TRANSFORM = "transform"
REASON_CONDITIONS = "conditions"


def is_within_root(root_real: str, candidate_real: str) -> bool:
    """Return True when ``candidate_real`` is the root or below it."""
    try:
        return Path(candidate_real).is_relative_to(Path(root_real))
    except ValueError:
        return False


def validate_root_config(root_arg: Any, templates: Sequence[str] | None) -> str | None:
    """Validate the ``--nested-noecho-root`` preconditions.

    Returns an error message (without parameter values) when the invocation
    must exit with code 2, otherwise ``None``.
    """
    if not root_arg:
        return None

    root_text = os.fspath(root_arg)
    root_real = os.path.realpath(os.path.expanduser(root_text))
    if not os.path.isdir(root_real):
        return (
            f"--nested-noecho-root directory does not exist or is not a "
            f"directory: {root_text}"
        )

    if not templates:
        return (
            "--nested-noecho-root requires exactly the top-level template to "
            "be provided with -t/--template or as a positional argument"
        )

    for filename in templates:
        template_real = os.path.realpath(os.fspath(filename))
        try:
            template_stat = os.stat(template_real)
        except OSError:
            return f"Top-level template is not a readable regular file: {filename}"
        if not stat.S_ISREG(template_stat.st_mode):
            return f"Top-level template must be a regular file: {filename}"
        if not is_within_root(root_real, template_real):
            return (
                f"Top-level template {filename} resolves outside the "
                f"--nested-noecho-root directory {root_text}"
            )

        template, matches = cfn_decode(template_real)
        if matches or not isinstance(template, dict):
            return f"Top-level template could not be decoded as a mapping: {filename}"
        if template.get("Transform"):
            return f"Top-level template must not declare Transform: {filename}"
        if template.get("Conditions"):
            return f"Top-level template must not declare Conditions: {filename}"

    return None


class FileRecord:
    """The cached result of reading one real path."""

    def __init__(
        self,
        real_path: str,
        template: dict[str, Any] | None = None,
        reason: str | None = None,
    ):
        self.real_path = real_path
        self.template = template
        self.reason = reason

    @property
    def usable(self) -> bool:
        return self.reason is None and isinstance(self.template, dict)


class NestedStackLoader:
    """Read-through cache of nested template files for one lint check.

    Each real path is decoded at most once.  The cache is intentionally not
    shared between checks: a new loader is created for every template run so
    that the next check re-reads templates from disk.
    """

    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(os.path.realpath(os.fspath(root)))
        self._records: dict[str, FileRecord] = {}

    def record_for_path(self, path: str | os.PathLike[str]) -> FileRecord:
        """Return the cached :class:`FileRecord` for a path."""
        real_path = os.path.realpath(os.fspath(path))
        record = self._records.get(real_path)
        if record is None:
            record = self._read(real_path)
            self._records[real_path] = record
        return record

    def _read(self, real_path: str) -> FileRecord:
        try:
            file_stat = os.stat(real_path)
        except FileNotFoundError:
            return FileRecord(real_path, reason=REASON_NOT_FOUND)
        except OSError:
            return FileRecord(real_path, reason=REASON_UNREADABLE)

        if not stat.S_ISREG(file_stat.st_mode):
            return FileRecord(real_path, reason=REASON_NOT_REGULAR_FILE)

        try:
            template, matches = cfn_decode(real_path)
        except Exception:  # pragma: no cover - decode is defensive
            return FileRecord(real_path, reason=REASON_UNREADABLE)

        if matches or template is None:
            return FileRecord(real_path, reason=REASON_DECODE_FAILED)
        if not isinstance(template, dict):
            return FileRecord(real_path, reason=REASON_NOT_MAPPING)
        if template.get("Transform"):
            return FileRecord(real_path, template=template, reason=REASON_TRANSFORM)
        if template.get("Conditions"):
            return FileRecord(real_path, template=template, reason=REASON_CONDITIONS)
        return FileRecord(real_path, template=template)

    def resolve_template_url(
        self,
        declaring_dir: str,
        template_url: Any,
        ancestor_chain: Sequence[str],
    ) -> FileRecord | None:
        """Resolve a stack ``TemplateURL`` against the strict root rules.

        Returns ``None`` when the URL is not a literal relative file path.
        Otherwise returns a :class:`FileRecord` whose ``reason`` explains any
        failure; a usable record carries the decoded child mapping.
        """
        if not isinstance(template_url, str) or not template_url:
            return None

        try:
            parsed = urlsplit(template_url)
        except ValueError:
            return None

        # Any URI scheme (http://, https://, s3://, file://, ...) is a URL
        # rather than a relative file path.
        if parsed.scheme:
            return FileRecord(template_url, reason=REASON_NOT_RELATIVE)

        # Absolute filesystem paths are explicitly not accepted.
        if os.path.isabs(template_url):
            return FileRecord(template_url, reason=REASON_NOT_RELATIVE)

        candidate_real = os.path.realpath(os.path.join(declaring_dir, template_url))

        if not is_within_root(str(self.root), candidate_real):
            return FileRecord(candidate_real, reason=REASON_OUTSIDE_ROOT)

        if candidate_real in ancestor_chain:
            return FileRecord(candidate_real, reason=REASON_ANCESTOR_CYCLE)

        return self.record_for_path(candidate_real)


class Frame:
    """One stack instance in the traversal.

    A frame pairs a decoded template with the parameter bindings passed by the
    stack resource that instantiated it.  The same template file used by two
    stack resources produces two frames with different ``key`` and bindings.
    """

    def __init__(
        self,
        key: tuple[str, ...],
        path: str,
        template: dict[str, Any],
        chain: tuple[str, ...],
        bindings: dict[str, Any] | None,
        parent: "Frame | None",
    ):
        self.key = key
        self.path = path
        self.template = template
        self.chain = chain
        self.bindings = bindings
        self.parent = parent


def parse_getatt_target(value: Any) -> tuple[str | None, str | None]:
    """Parse a nested-stack output GetAtt target.

    Accepts ``"Child.Outputs.Name"`` and ``["Child", "Outputs.Name"]`` (the
    latter is also how ``!GetAtt Child.Outputs.Name`` is decoded).  Returns
    ``(child_logical_id, output_name)`` or ``(None, None)`` for anything else.
    """
    if isinstance(value, str):
        parts = value.split(".")
        if len(parts) >= 3 and parts[1] == "Outputs" and parts[0]:
            return parts[0], ".".join(parts[2:])
        return None, None

    if isinstance(value, list) and len(value) == 2:
        child, attribute = value
        if not isinstance(child, str) or not child:
            return None, None
        if isinstance(attribute, str) and attribute.startswith("Outputs."):
            output_name = attribute[len("Outputs.") :]
            if output_name:
                return child, output_name
        if (
            isinstance(attribute, list)
            and len(attribute) == 2
            and attribute[0] == "Outputs"
            and isinstance(attribute[1], str)
            and attribute[1]
        ):
            return child, attribute[1]

    return None, None


class NestedNoEchoAnalyzer:
    """Trace top-level Output values through nested stack instances."""

    def __init__(self, loader: NestedStackLoader, cfn: Any):
        self.loader = loader
        self.cfn = cfn
        template = getattr(cfn, "template", None)
        self.top_template: dict[str, Any] = (
            template if isinstance(template, dict) else {}
        )
        filename = getattr(cfn, "filename", None)
        self.top_path: str | None = (
            os.path.realpath(os.fspath(filename)) if filename else None
        )
        self._memo: dict[tuple[Any, ...], int] = {}
        self._active: set[tuple[Any, ...]] = set()

    def analyze_outputs(self) -> dict[str, int]:
        """Return the classification bit mask for every top-level Output."""
        outputs = self.top_template.get("Outputs")
        if not isinstance(outputs, dict):
            return {}

        top_chain: tuple[str, ...] = (self.top_path,) if self.top_path else ()
        top_frame = Frame(
            key=(),
            path=self.top_path or "",
            template=self.top_template,
            chain=top_chain,
            bindings=None,
            parent=None,
        )

        results: dict[str, int] = {}
        for output_name, output in outputs.items():
            if not isinstance(output, dict):
                results[str(output_name)] = UNKNOWN
                continue
            results[str(output_name)] = self.trace(output.get("Value"), top_frame)
        return results

    # ------------------------------------------------------------------
    # Expression tracing
    # ------------------------------------------------------------------

    def trace(self, expr: Any, frame: Frame) -> int:
        """Classify an expression in the context of ``frame``."""
        # Scalars are literal values.  ``bool`` is a subclass of ``int`` but
        # both are public literals here.
        if expr is None or isinstance(expr, (str, int, float, bool)):
            return PUBLIC

        if isinstance(expr, list):
            # A bare list is not a supported expression value.  Lists only
            # appear as intrinsic arguments and are handled there.
            return UNKNOWN

        if not isinstance(expr, dict) or len(expr) != 1:
            return UNKNOWN

        function, argument = next(iter(expr.items()))
        if function == "Ref":
            return self._trace_ref(argument, frame)
        if function == "Fn::Join":
            return self._trace_join(argument, frame)
        if function == "Fn::GetAtt":
            return self._trace_getatt(argument, frame)

        # Fn::Sub, Fn::If, Fn::FindInMap, Fn::Select, ... are not part of
        # the supported grammar and count as unknown.
        return UNKNOWN

    def _trace_join(self, argument: Any, frame: Frame) -> int:
        if not isinstance(argument, list) or len(argument) != 2:
            return UNKNOWN
        _separator, elements = argument
        if not isinstance(elements, list):
            return UNKNOWN

        result = PUBLIC
        for element in elements:
            result |= self.trace(element, frame)
            if result == SENSITIVE | UNKNOWN:
                break
        return result

    def _trace_ref(self, name: Any, frame: Frame) -> int:
        if not isinstance(name, str) or not name:
            return UNKNOWN

        token = ("ref", frame.key, name)
        if token in self._memo:
            return self._memo[token]
        if token in self._active:
            # Semantic cycle through parameter passing / output references.
            return UNKNOWN

        self._active.add(token)
        try:
            result = self._resolve_parameter(name, frame)
        finally:
            self._active.discard(token)
        self._memo[token] = result
        return result

    def _resolve_parameter(self, name: str, frame: Frame) -> int:
        parameters = frame.template.get("Parameters")
        declaration = parameters.get(name) if isinstance(parameters, dict) else None
        if not isinstance(declaration, dict):
            # Reference to a parameter that is not declared in this template.
            return UNKNOWN

        # NoEcho must be the boolean true (YAML ``NoEcho: true``).
        if declaration.get("NoEcho") is True:
            return SENSITIVE

        if frame.parent is None:
            # Top-level parameters that are not NoEcho are treated as public.
            return PUBLIC

        # Child instance: the value passed by the declaring stack resource wins,
        # then the parameter Default; with neither the value is unknown.
        bindings = frame.bindings
        if isinstance(bindings, dict) and name in bindings:
            return self.trace(bindings[name], frame.parent)

        if "Default" in declaration:
            return self.trace(declaration["Default"], frame)

        return UNKNOWN

    def _trace_getatt(self, argument: Any, frame: Frame) -> int:
        child_id, output_name = parse_getatt_target(argument)
        if child_id is None or output_name is None:
            return UNKNOWN

        resources = frame.template.get("Resources")
        if not isinstance(resources, dict):
            return UNKNOWN
        resource = resources.get(child_id)
        if not isinstance(resource, dict):
            # GetAtt targets a resource that is not a nested stack instance.
            return UNKNOWN
        if resource.get("Type") != "AWS::CloudFormation::Stack":
            return UNKNOWN

        properties = resource.get("Properties")
        if not isinstance(properties, dict):
            return UNKNOWN

        declaring_dir = os.path.dirname(frame.path) if frame.path else ""
        record = self.loader.resolve_template_url(
            declaring_dir=declaring_dir,
            template_url=properties.get("TemplateURL"),
            ancestor_chain=frame.chain,
        )
        if record is None or not record.usable or record.template is None:
            # Unknown child stack: its outputs cannot be traced.
            return UNKNOWN

        raw_parameters = properties.get("Parameters")
        child_frame = Frame(
            key=frame.key + (child_id,),
            path=record.real_path,
            template=record.template,
            chain=frame.chain + (record.real_path,),
            bindings=raw_parameters if isinstance(raw_parameters, dict) else None,
            parent=frame,
        )
        return self._trace_output(output_name, child_frame)

    def _trace_output(self, output_name: str, frame: Frame) -> int:
        token = ("output", frame.key, output_name)
        if token in self._memo:
            return self._memo[token]
        if token in self._active:
            return UNKNOWN

        self._active.add(token)
        try:
            outputs = frame.template.get("Outputs")
            output = outputs.get(output_name) if isinstance(outputs, dict) else None
            if not isinstance(output, dict) or "Value" not in output:
                result = UNKNOWN
            else:
                result = self.trace(output.get("Value"), frame)
        finally:
            self._active.discard(token)
        self._memo[token] = result
        return result


def create_loader_for_cfn(config: Any, cfn: Any) -> NestedStackLoader | None:
    """Create the per-template-run loader when the switch is enabled.

    The loader is attached to the :class:`~cfnlint.template.template.Template`
    so that the E2025/W2025 rules and E3043 share the same read cache.
    """
    root = getattr(config, "nested_noecho_root", None)
    if not root:
        return None
    loader = NestedStackLoader(root)
    try:
        setattr(cfn, "nested_noecho_loader", loader)
    except Exception:  # pragma: no cover - Template allows attribute assignment
        pass
    return loader
