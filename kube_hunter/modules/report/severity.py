"""
Environment-context based severity recalculation.

The same finding can carry a very different risk depending on the environment it
was found in. This module keeps the static, category based severity produced by
the hunters (see ``Vulnerability.severity``) untouched and adds a single,
unified recalculation pass that adjusts it based on environment context
factors:

* ``public_exposed``             - the affected surface is reachable from the
                                   public internet
* ``has_high_privilege_subject`` - a high privilege principal (e.g. a
                                   cluster-admin binding) is available
* ``persistence``                - persistence (e.g. a persistent backdoor)
                                   exists in the environment

Each present factor bumps the severity by one level. Adjustments are bounded by
the highest supported severity, so stacked factors can never exceed the scale.
Manually registered overrides always win over the calculated severity.

The recalculation is additive: every original report field keeps its meaning
and new fields describe the contextual severity and the basis for it.
"""
import json
import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Severities are the same values already emitted by Vulnerability.get_severity().
SEVERITY_ORDER = ("low", "medium", "high")
SEVERITY_LEVELS = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
MIN_SEVERITY_LEVEL = 0
MAX_SEVERITY_LEVEL = len(SEVERITY_ORDER) - 1

# One level per present factor.
FACTOR_DELTA = 1
FACTOR_PUBLIC_EXPOSED = "public_exposed"
FACTOR_HIGH_PRIVILEGE_SUBJECT = "has_high_privilege_subject"
FACTOR_PERSISTENCE = "persistence"
CONTEXT_FACTORS = (
    FACTOR_PUBLIC_EXPOSED,
    FACTOR_HIGH_PRIVILEGE_SUBJECT,
    FACTOR_PERSISTENCE,
)
FACTOR_LABELS = {
    FACTOR_PUBLIC_EXPOSED: "public exposure",
    FACTOR_HIGH_PRIVILEGE_SUBJECT: "high-privilege subject",
    FACTOR_PERSISTENCE: "persistence",
}

FACTOR_PRESENT = "present"
FACTOR_ABSENT = "absent"
FACTOR_UNKNOWN = "unknown"

DEFAULT_ENVIRONMENT_NAME = "default"


def clamp_severity_level(level: int) -> int:
    """Bound a numeric severity level to the supported scale."""
    return max(MIN_SEVERITY_LEVEL, min(MAX_SEVERITY_LEVEL, level))


def severity_from_level(level: int) -> str:
    return SEVERITY_ORDER[clamp_severity_level(level)]


@dataclass
class EnvironmentContext:
    """Contextual information about a single environment.

    Factor values are tri-state:
    * ``True``  - the factor is present, it raises the severity
    * ``False`` - the factor is known to be absent, no adjustment is made
    * ``None``  - no information is available for the factor (treated as
                  absent for scoring but recorded as ``unknown`` in the basis)

    A context without ``locations`` applies to every finding. When locations
    are provided the context only applies to findings whose ``location()``
    matches one of them, which allows several environments to describe the
    same finding.
    """

    name: str
    public_exposed: Optional[bool] = None
    has_high_privilege_subject: Optional[bool] = None
    persistence: Optional[bool] = None
    locations: Optional[List[str]] = None

    def factor_value(self, factor: str) -> Optional[bool]:
        return {
            FACTOR_PUBLIC_EXPOSED: self.public_exposed,
            FACTOR_HIGH_PRIVILEGE_SUBJECT: self.has_high_privilege_subject,
            FACTOR_PERSISTENCE: self.persistence,
        }[factor]

    def applies_to(self, location: str) -> bool:
        return not self.locations or location in self.locations


@dataclass
class SeverityOverride:
    """A manually assigned severity for matching findings."""

    severity: str
    vid: Optional[str] = None
    name: Optional[str] = None
    location: Optional[str] = None
    reason: Optional[str] = None

    def matches(self, vuln: Any) -> bool:
        if self.vid is not None and self.vid != vuln.get_vid():
            return False
        if self.name is not None and self.name != vuln.get_name():
            return False
        if self.location is not None and self.location != vuln.location():
            return False
        return True


@dataclass
class ContextAssessment:
    """Recalculation outcome for one finding in one environment."""

    environment: str
    factors: Dict[str, str]
    adjusted_severity: str
    rationale: str
    capped: bool = False


@dataclass
class SeverityRecalculation:
    """Final recalculation outcome for one finding."""

    vid: str
    name: str
    location: str
    base_severity: str
    final_severity: str
    overridden: bool = False
    override_reason: Optional[str] = None
    assessments: List[ContextAssessment] = field(default_factory=list)

    @property
    def rationale(self) -> str:
        """Human readable basis of the final severity."""
        if self.overridden:
            reason = f": {self.override_reason}" if self.override_reason else ""
            return f"manually overridden to {self.final_severity}{reason}"
        return " | ".join(assessment.rationale for assessment in self.assessments)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "vid": self.vid,
            "vulnerability": self.name,
            "location": self.location,
            "base_severity": self.base_severity,
            "final_severity": self.final_severity,
            "overridden": self.overridden,
            "override_reason": self.override_reason,
            "context_factors": [
                {
                    "environment": assessment.environment,
                    "factors": dict(assessment.factors),
                    "adjusted_severity": assessment.adjusted_severity,
                    "capped": assessment.capped,
                    "rationale": assessment.rationale,
                }
                for assessment in self.assessments
            ],
            "basis": self.rationale,
        }


class SeverityRegistry:
    """Thread safe store of environment contexts and manual overrides."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._contexts: List[EnvironmentContext] = []
        self._overrides: List[SeverityOverride] = []

    def reset(self) -> None:
        with self._lock:
            self._contexts = []
            self._overrides = []

    def register_context(self, context: EnvironmentContext) -> None:
        with self._lock:
            self._contexts.append(context)
            logger.info(f'Registered environment context "{context.name}"')

    def register_override(self, override: SeverityOverride) -> None:
        if override.severity not in SEVERITY_LEVELS:
            raise ValueError(
                f'Unknown severity "{override.severity}", expected one of: {", ".join(SEVERITY_ORDER)}'
            )
        with self._lock:
            self._overrides.append(override)
            logger.info(f'Registered manual severity override "{override.severity}"')

    def contexts_for(self, location: str) -> List[EnvironmentContext]:
        with self._lock:
            contexts = [context for context in self._contexts if context.applies_to(location)]
            if not contexts:
                # No context registered for this finding: every factor is unknown.
                return [EnvironmentContext(name=DEFAULT_ENVIRONMENT_NAME)]
            return contexts

    def override_for(self, vuln: Any) -> Optional[SeverityOverride]:
        with self._lock:
            for override in self._overrides:
                if override.matches(vuln):
                    return override
        return None

    def has_contexts(self) -> bool:
        with self._lock:
            return bool(self._contexts)


# Module level singleton used by the report pipeline and by plugins/hunters.
registry = SeverityRegistry()


def register_context(context: EnvironmentContext) -> None:
    registry.register_context(context)


def register_severity_override(override: SeverityOverride) -> None:
    registry.register_override(override)


def _assess_environment(base_severity: str, context: EnvironmentContext) -> ContextAssessment:
    base_level = SEVERITY_LEVELS[base_severity]
    factor_states: Dict[str, str] = {}
    present_labels: List[str] = []

    for factor in CONTEXT_FACTORS:
        value = context.factor_value(factor)
        if value is True:
            factor_states[factor] = FACTOR_PRESENT
            present_labels.append(FACTOR_LABELS[factor])
        elif value is False:
            factor_states[factor] = FACTOR_ABSENT
        else:
            factor_states[factor] = FACTOR_UNKNOWN

    raw_level = base_level + FACTOR_DELTA * len(present_labels)
    capped = raw_level > MAX_SEVERITY_LEVEL
    adjusted_level = clamp_severity_level(raw_level)
    adjusted_severity = SEVERITY_ORDER[adjusted_level]

    if present_labels:
        rationale = (
            f"{context.name}: base {base_severity} raised by "
            f"{', '.join(present_labels)} to {adjusted_severity}"
        )
        if capped:
            rationale += " (capped at highest severity)"
    else:
        rationale = f"{context.name}: no applicable context factors; base severity {base_severity} retained"

    return ContextAssessment(
        environment=context.name,
        factors=factor_states,
        adjusted_severity=adjusted_severity,
        rationale=rationale,
        capped=capped,
    )


def recalculate_severity(vuln: Any, severity_registry: Optional[SeverityRegistry] = None) -> SeverityRecalculation:
    """Recalculate the severity of a single finding from its environment context."""
    severity_registry = severity_registry or registry
    location = vuln.location()
    base_severity = vuln.get_severity()

    override = severity_registry.override_for(vuln)
    if override is not None:
        return SeverityRecalculation(
            vid=vuln.get_vid(),
            name=vuln.get_name(),
            location=location,
            base_severity=base_severity,
            final_severity=override.severity,
            overridden=True,
            override_reason=override.reason,
            assessments=[],
        )

    assessments = [
        _assess_environment(base_severity, context) for context in severity_registry.contexts_for(location)
    ]
    # A finding can be described by several environments: the worst case wins.
    final_severity = SEVERITY_ORDER[
        max(SEVERITY_LEVELS[assessment.adjusted_severity] for assessment in assessments)
    ]

    return SeverityRecalculation(
        vid=vuln.get_vid(),
        name=vuln.get_name(),
        location=location,
        base_severity=base_severity,
        final_severity=final_severity,
        assessments=assessments,
    )


def recalculate_all(vulnerabilities: List[Any], severity_registry: Optional[SeverityRegistry] = None) -> List[Any]:
    """Run the unified recalculation pass over every finding before reporting.

    The result is attached to each vulnerability as ``context_severity`` so all
    reporters render the exact same recalculated values. The call is
    idempotent: rerunning it replaces any previous recalculation.
    """
    severity_registry = severity_registry or registry
    for vuln in vulnerabilities:
        vuln.context_severity = recalculate_severity(vuln, severity_registry)
    return vulnerabilities


def load_context_file(path: str, severity_registry: Optional[SeverityRegistry] = None) -> None:
    """Load environment contexts and manual overrides from a JSON file.

    Expected structure::

        {
          "contexts": [
            {"name": "prod-public",
             "public_exposed": true,
             "has_high_privilege_subject": false,
             "persistence": null,
             "locations": ["10.0.0.1:6443"]}
          ],
          "overrides": [
            {"severity": "low", "vid": "KHV002", "reason": "accepted risk SEC-123"}
          ]
        }
    """
    severity_registry = severity_registry or registry
    with open(path) as context_file:
        payload = json.load(context_file)

    for raw_context in payload.get("contexts", []):
        severity_registry.register_context(
            EnvironmentContext(
                name=raw_context["name"],
                public_exposed=raw_context.get(FACTOR_PUBLIC_EXPOSED),
                has_high_privilege_subject=raw_context.get(FACTOR_HIGH_PRIVILEGE_SUBJECT),
                persistence=raw_context.get(FACTOR_PERSISTENCE),
                locations=raw_context.get("locations"),
            )
        )

    for raw_override in payload.get("overrides", []):
        severity_registry.register_override(
            SeverityOverride(
                severity=raw_override["severity"],
                vid=raw_override.get("vid"),
                name=raw_override.get("name"),
                location=raw_override.get("location"),
                reason=raw_override.get("reason"),
            )
        )
