# SQS redrive key audit

When an SQS queue redrives messages to a dead-letter queue (DLQ), both queues
have to use the same `KmsMasterKeyId` or the messages cannot be delivered.
Templates that create the queues conditionally make this hard to check
statically: whether the two queues exist at the same time, and which key each
one gets, can depend on parameter values and conditions.

The audit is enabled with a command line switch:

```bash
cfn-lint --sqs-redrive-key-audit -t template.yaml
```

It can also be enabled through the `sqs_redrive_key_audit` key of a
`.cfnlintrc` file or of the template `Metadata` `cfn-lint` `config` section.
When the switch is off, cfn-lint behaves exactly as before.

## How it works

The audit evaluates the redrive policy of every `AWS::SQS::Queue` against
**groups of parameter values**:

* Values given with `--parameters Key=Value` are fixed for every group.
* Every other parameter ranges over all the strings of its `AllowedValues`.
  A `Default` does not narrow the range.
* Only parameters that are relevant to the redrive relationship take part in a
  group, so pinning unrelated parameters never changes the conclusions.

The same group of values is applied to the `Condition` of both resources and
to every `Fn::If` inside `RedrivePolicy` and the queue properties. Conditions
built from `Fn::Equals` between strings and parameter `Ref`s, `Condition`
references and `Fn::And`/`Fn::Or`/`Fn::Not` are evaluated. A named condition
that cannot be explained this way keeps one shared (but unknown) true/false
value everywhere inside the group, and the audit enumerates every combination
of those unknowns.

`{"Ref": "AWS::NoValue"}` is treated as absent: when the `RedrivePolicy`
disappears there is no forwarding and no key is compared. `Fn::GetAtt`
targets of the form `Queue.Arn` or `[Queue, Arn]` are resolved to the SQS
queues of the same template; targets or key values that cannot be resolved
are recorded as unknown.

When both queues exist in a group, their `KmsMasterKeyId` values have to be
byte-identical non-empty strings. A parameter `Ref` takes the value of the
group; a missing field or an empty string is a violation.

## Findings

| Rule | Level | Meaning |
| ---- | ----- | ------- |
| `E3515` | Error | A group of parameter values was found in which a key violation is certain no matter how the unresolved conditions evaluate. The message lists the relevant parameter values. |
| `W3515` | Warning | A key violation is still possible in some parameter/condition combination, but it cannot be verified (for example an unresolvable target or key value). |

Both findings point at the `deadLetterTargetArn` of the source queue, with at
most one finding per rule and path.

The switch also makes two existing rules consistent with the same groups of
parameter values:

* `W1001` reports the forwarding only when the target queue is referenced but
  absent inside the same group.
* `E3502` compares `FifoQueue` only for queues that exist in the same group
  (a missing `FifoQueue` counts as `false`).

No parameters or conclusions are carried over from one run to the next.

## Example

Using the conditional queues of
`test/fixtures/templates/issues/sam_w_conditions.yaml`:

```yaml
Parameters:
  VmdEnabled:
    Type: String
    AllowedValues: [true, false]
Conditions:
  VmdEnabled: !Equals [true, !Ref VmdEnabled]
Resources:
  VmdEventsQueue:
    Type: AWS::SQS::Queue
    Condition: VmdEnabled
    Properties:
      KmsMasterKeyId: alias/sqs-key
      RedrivePolicy:
        deadLetterTargetArn: !GetAtt VmdEventsDeadLetterQueue.Arn
  VmdEventsDeadLetterQueue:
    Type: AWS::SQS::Queue
    Condition: VmdEnabled
    Properties:
      KmsMasterKeyId: alias/sqs-key
```

```bash
cfn-lint --sqs-redrive-key-audit -t template.yaml
```

This template is clean: in the group `VmdEnabled='true'` both queues exist
with the same key, and in the group `VmdEnabled='false'` neither queue
exists. If the dead-letter queue used `alias/other-key` instead, the audit
would report:

```text
E3515 KmsMasterKeyId 'alias/sqs-key' on queue 'VmdEventsQueue' does not match 'alias/other-key' on dead-letter queue 'VmdEventsDeadLetterQueue' when parameters VmdEnabled='true'
```

Parameter values can be pinned to audit a specific deployment:

```bash
cfn-lint --sqs-redrive-key-audit -t template.yaml --parameters VmdEnabled=true
```
