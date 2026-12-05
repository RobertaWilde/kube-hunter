# Environment-context severity recalculation

The same finding does not carry the same risk in every environment. A
Kubernetes API server exposed to the public internet, reachable by a
cluster-admin service account, or paired with an existing persistence
mechanism is materially more dangerous than the same finding on an isolated,
read-only endpoint.

kube-hunter keeps the static severity assigned to each finding category and
adds a single, unified recalculation pass that adjusts severities based on
environment context **before any report is rendered**. Every reporter
(`plain`, `json`, `yaml`) consumes the exact same recalculated values.

## Context factors

Each present factor raises the severity by one level:

| Factor | Meaning |
| --- | --- |
| `public_exposed` | The affected surface is reachable from the public internet |
| `has_high_privilege_subject` | A high-privilege principal (e.g. a cluster-admin binding) is available |
| `persistence` | A persistence mechanism (e.g. a persistent backdoor) exists |

Factor values are tri-state:

* `true` - the factor is present, it raises the severity
* `false` - the factor is known to be absent, no adjustment is made
* `null` / omitted - no information is available; recorded as `unknown` and treated as absent for scoring

Adjustments are bounded by the severity scale (`low` → `medium` → `high`), so
stacked factors can never exceed `high`. When the raw adjustment would exceed
the top of the scale the assessment is marked as capped and the rationale
states this explicitly.

## Providing context

Pass a JSON file with `--context-file`:

```json
{
  "contexts": [
    {
      "name": "dmz",
      "public_exposed": true,
      "has_high_privilege_subject": true,
      "persistence": null,
      "locations": ["203.0.113.10:6443"]
    },
    {
      "name": "internal",
      "public_exposed": false,
      "has_high_privilege_subject": false,
      "persistence": false
    }
  ],
  "overrides": [
    {"severity": "low", "vid": "KHV002", "reason": "accepted risk SEC-123"}
  ]
}
```

```shell
kube-hunter --remote 203.0.113.10 --report json --context-file ./context.json
```

A context without `locations` applies to every finding. A context with
`locations` only applies to findings whose location matches, which allows
several environments to describe the same finding; the worst-case adjusted
severity then wins.

Contexts and overrides can also be registered programmatically through
`kube_hunter.modules.report.severity`:

```python
from kube_hunter.modules.report.severity import (
    EnvironmentContext,
    SeverityOverride,
    register_context,
    register_severity_override,
)

register_context(EnvironmentContext(name="dmz", public_exposed=True))
register_severity_override(SeverityOverride(severity="low", vid="KHV002"))
```

## Manual overrides

An override pins the final severity of matching findings and always wins over
the contextual calculation. Overrides match by any combination of `vid`,
`name`, and `location`; an override without matchers applies to every finding.
Invalid severity values are rejected at registration time.

## Finding → context factors → final severity

The plain report gains a dedicated table after the vulnerabilities table. The
JSON/YAML reports keep every original field unchanged (including `severity`,
which remains the static base severity) and add:

* on each vulnerability entry: `context_severity`, `severity_overridden`,
  `context_factors`, `severity_basis`
* a top-level `contextual_severities` list, one row per finding with
  `base_severity`, per-environment `context_factors`, `final_severity`,
  override flag and human-readable `basis`

Example JSON fragment:

```json
{
  "vid": "KHV050",
  "vulnerability": "Unauthenticated access to API",
  "location": "203.0.113.10:6443",
  "severity": "medium",
  "context_severity": "high",
  "severity_overridden": false,
  "context_factors": [
    {
      "environment": "dmz",
      "factors": {
        "public_exposed": "present",
        "has_high_privilege_subject": "present",
        "persistence": "unknown"
      },
      "adjusted_severity": "high",
      "capped": true,
      "rationale": "dmz: base medium raised by public exposure, high-privilege subject to high (capped at highest severity)"
    }
  ],
  "severity_basis": "dmz: base medium raised by public exposure, high-privilege subject to high (capped at highest severity)"
}
```

## Boundary behavior

* **All context missing** - when no context matches a finding (or every factor
  is `null`), the base severity is retained and every factor is reported as
  `unknown`.
* **Stacked factors above the ceiling** - adjustments are clamped at `high`;
  the assessment is flagged `capped`.
* **One finding, multiple environments** - every matching environment is
  assessed separately and the highest adjusted severity becomes the final one.
* **Manual override** - overrides short-circuit the calculation, keep the base
  severity visible, and record the override reason as the basis.

Recalculation of 10,000 findings completes in well under 300 ms on commodity
hardware (typically ~35 ms), covered by a performance test.
