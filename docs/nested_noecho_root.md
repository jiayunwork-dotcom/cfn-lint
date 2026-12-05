# Nested-stack NoEcho output audit

Before deploying, you can ask cfn-lint which **top-level outputs** carry
sensitive values that originate from `NoEcho` parameters, including values
that travel through one or more `AWS::CloudFormation::Stack` nested stacks.

The audit is opt-in and enabled with the `--nested-noecho-root` option:

```bash
cfn-lint --nested-noecho-root DIR -t template.yaml -f json
```

* `DIR` is the root directory that contains the top-level template and every
  nested template reached through a relative `TemplateURL`.
* `-t template.yaml` is the top-level template. It may also be passed as a
  positional argument (`cfn-lint --nested-noecho-root DIR template.yaml`).
* `-f json` is optional; it prints the findings as the usual JSON report.

When the option is omitted, cfn-lint behaves exactly as before and the new
rules do not run.

## Preconditions (exit code 2)

The option is a safety boundary for file access. If any of the following is
not satisfied, cfn-lint prints an error on stderr and exits with code `2`
before linting:

1. `DIR` is an existing directory (its real path is used).
2. The top-level template is a regular file whose real path is inside the
   real path of `DIR` (symlinks and `..` are resolved).
3. The top-level template decodes to a mapping.
4. The top-level template does **not** declare `Transform`.
5. The top-level template does **not** declare `Conditions`.

Examples:

```bash
# Good: template.yaml and child templates live under ./deploy
cfn-lint --nested-noecho-root ./deploy -t ./deploy/template.yaml -f json

# Exit 2: the top template is outside the root directory
cfn-lint --nested-noecho-root ./deploy -t /tmp/elsewhere/template.yaml

# Exit 2: the top template declares Conditions (the audit does not model
# condition evaluation for stack instances)
cfn-lint --nested-noecho-root . -t template-with-conditions.yaml
```

## How nested stacks are resolved

For every `AWS::CloudFormation::Stack` resource, `TemplateURL` is accepted only
when it is a **literal relative file path**, interpreted relative to the
directory of the template that declares the stack:

* `./child.yaml`, `child.yaml`, `../shared/child.yaml` are relative paths.
* `https://...`, `http://...`, `s3://...`, `file://...` and any other URI
  with a scheme are URLs and are not read.
* Absolute filesystem paths are rejected.
* The resolved real path must stay inside `DIR`.
* A real path that is already on the current instance's ancestor chain
  (a template including itself or an ancestor) makes that instance unknown.
* The target must be a regular file that is readable and decodes to a
  mapping.
* A child template that declares `Transform` or `Conditions` makes the
  instance unknown.

Every real path is read at most once per check. The decoded contents are
shared by the E2025/W2025 analysis and by the existing E3043 nested-stack
parameter checks; E3043 skips stack instances that the strict resolver cannot
resolve. The cache is per check: running cfn-lint again (or running the rules
again in the same process) re-reads the templates from disk.

When the same template file is used by several stack resources, each resource
is a separate **instance** with its own `Properties.Parameters` and its own
output judgments.

## How values are traced

Each `Outputs.<Name>.Value` of the top-level template is traced through a small
explicit grammar:

* A string (or other scalar) literal is **public**.
* `{"Ref": "ParameterName"}` follows a parameter declared in the current
  template:
  * At the top level, a parameter with `NoEcho: true` (the boolean `true`) is
    **sensitive**; every other top-level parameter is public.
  * In a child instance, a parameter declared with `NoEcho: true` is
    sensitive. Otherwise its value is the expression passed in that stack
    resource's `Properties.Parameters`, traced in the declaring template; if
    it was not passed, the parameter's `Default` (traced in the child
    template) is used; if neither exists, the value is **unknown**.
* `{"Fn::Join": [separator, [element, ...]]}` traces every element of the
  element list. One sensitive element makes the join sensitive; one unknown
  element makes the join unknown.
* `{"Fn::GetAtt": "Child.Outputs.Name"}` or
  `{"Fn::GetAtt": ["Child", "Outputs.Name"]}` follows the named output of the
  `Child` stack instance and traces that output's `Value` in the child
  template. The `!GetAtt Child.Outputs.Name` YAML tag decodes to the list
  form and is handled the same way.

Any other expression (`Fn::Sub`, `Fn::If`, `Fn::FindInMap`, ...), a Ref to a
parameter that is not declared, a GetAtt that does not target a nested stack
output, an output that is not declared, or an unknown child stack is classified
as **unknown**.

A top-level output can reach both a sensitive parameter and an unknown value
(for example a `Fn::Join` mixing a `NoEcho` Ref with an unresolvable GetAtt);
in that case both findings are reported for the same Value.

## Findings

| Rule | Level | Meaning |
| ---- | ----- | ------- |
| `E2025` | Error | The output Value traces to a parameter declared with `NoEcho: true`, directly or through one or more nested stack outputs. |
| `W2025` | Warning | The output Value cannot be fully traced through the supported grammar or the nested stack chain, so it may carry an unaccounted sensitive value. |

Both findings are located at `Outputs.<Name>.Value` (the JSON `Location.Path`
is `["Outputs", "<Name>", "Value"]`). Finding messages describe the output and
the kind of trace but **never include parameter values**, so the secret values
the audit is tracking are not copied into the report.

Like other cfn-lint findings, `E2025` contributes exit code `2` and `W2025`
contributes exit code `4` under the default `--non-zero-exit-code
informational`; the process exit code is the bitwise combination. Use
`--non-zero-exit-code none` to only print the report, or `-i E2025` /
`-i W2025` to suppress a rule.

## Example

```text
deploy/
├── template.yaml        # top-level template (no Transform/Conditions)
├── secret_child.yaml    # child with a NoEcho parameter and an output
└── plain_child.yaml     # child with ordinary parameters and outputs
```

`deploy/template.yaml`:

```yaml
Parameters:
  TopSecret:
    Type: String
    NoEcho: true
Resources:
  SecretStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./secret_child.yaml
      Parameters:
        SecretInput: !Ref TopSecret
  PublicStack:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./plain_child.yaml
      Parameters:
        PlainInput: plain-value
Outputs:
  LeakedSecret:
    Value: !GetAtt SecretStack.Outputs.SecretOut
  PublicOutput:
    Value: !GetAtt PublicStack.Outputs.PlainOut
```

`deploy/secret_child.yaml`:

```yaml
Parameters:
  SecretInput:
    Type: String
Resources: {}
Outputs:
  SecretOut:
    Value: !Ref SecretInput
```

Running:

```bash
cfn-lint --nested-noecho-root deploy -t deploy/template.yaml -f json
```

reports one `E2025` at `Outputs.LeakedSecret.Value` and no finding for
`Outputs.PublicOutput`. If `SecretStack` used a URL instead of a relative path,
the `LeakedSecret` trace would instead (or additionally) produce `W2025`.

The repository fixture tree
`test/fixtures/templates/nested_noecho/` exercises direct `NoEcho` Refs,
top-level `NoEcho` passed into a child, a child-declared `NoEcho` default,
per-instance reuse of one child file, `Fn::Join` combinations, two levels of
nesting, and every unknown-instance condition. The tests in
`test/unit/rules/outputs/test_nested_noecho_root.py` cover the contract.
