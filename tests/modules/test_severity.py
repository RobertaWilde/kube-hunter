# flake8: noqa: E402
import json
import time

from kube_hunter.conf import Config, set_config

set_config(Config())

from kube_hunter.modules.report import severity
from kube_hunter.modules.report.severity import (
    EnvironmentContext,
    SeverityOverride,
    SeverityRegistry,
    FACTOR_PRESENT,
    FACTOR_ABSENT,
    FACTOR_UNKNOWN,
    FACTOR_PUBLIC_EXPOSED,
    FACTOR_HIGH_PRIVILEGE_SUBJECT,
    FACTOR_PERSISTENCE,
    load_context_file,
    recalculate_all,
    recalculate_severity,
)


class FakeHunter:
    @staticmethod
    def get_name():
        return "FakeHunter"


class FakeCategory:
    name = "Discovery // Access the K8S API Server"

    @classmethod
    def get_name(cls):
        return cls.name


class FakeFinding:
    """Duck-typed stand-in for a Vulnerability event."""

    def __init__(self, vid="KHV050", name="Access to K8s API Server", location="10.0.0.1:6443", base="medium"):
        self._vid = vid
        self._name = name
        self._location = location
        self._base = base
        self.category = FakeCategory
        self.evidence = "evidence"
        self.hunter = FakeHunter()

    def get_vid(self):
        return self._vid

    def get_name(self):
        return self._name

    def location(self):
        return self._location

    def get_severity(self):
        return self._base

    def explain(self):
        return "finding description"


def fresh_registry():
    reg = SeverityRegistry()
    return reg


def test_all_context_missing_retains_base_severity():
    # Boundary: no context registered at all - every factor is unknown.
    reg = fresh_registry()
    finding = FakeFinding(base="medium")

    result = recalculate_severity(finding, reg)

    assert result.base_severity == "medium"
    assert result.final_severity == "medium"
    assert result.overridden is False
    assert len(result.assessments) == 1
    assessment = result.assessments[0]
    assert assessment.environment == severity.DEFAULT_ENVIRONMENT_NAME
    assert set(assessment.factors.values()) == {FACTOR_UNKNOWN}
    assert "retained" in assessment.rationale


def test_empty_context_with_all_none_factors_is_equivalent_to_missing():
    # Boundary: a registered context where every factor is missing.
    reg = fresh_registry()
    reg.register_context(EnvironmentContext(name="blind-env"))
    finding = FakeFinding(base="low")

    result = recalculate_severity(finding, reg)

    assert result.final_severity == "low"
    factors = result.assessments[0].factors
    assert factors == {
        FACTOR_PUBLIC_EXPOSED: FACTOR_UNKNOWN,
        FACTOR_HIGH_PRIVILEGE_SUBJECT: FACTOR_UNKNOWN,
        FACTOR_PERSISTENCE: FACTOR_UNKNOWN,
    }


def test_each_present_factor_raises_one_level():
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(
            name="prod",
            public_exposed=True,
            has_high_privilege_subject=False,
            persistence=None,
        )
    )
    finding = FakeFinding(base="low")

    result = recalculate_severity(finding, reg)
    assessment = result.assessments[0]

    assert result.final_severity == "medium"
    assert assessment.factors[FACTOR_PUBLIC_EXPOSED] == FACTOR_PRESENT
    assert assessment.factors[FACTOR_HIGH_PRIVILEGE_SUBJECT] == FACTOR_ABSENT
    assert assessment.factors[FACTOR_PERSISTENCE] == FACTOR_UNKNOWN
    assert "public exposure" in assessment.rationale


def test_stacked_factors_are_capped_at_highest_severity():
    # Boundary: all three factors present on a medium finding would exceed the
    # top of the scale; the result must be capped at "high".
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(
            name="hostile",
            public_exposed=True,
            has_high_privilege_subject=True,
            persistence=True,
        )
    )
    finding = FakeFinding(base="medium")

    result = recalculate_severity(finding, reg)
    assessment = result.assessments[0]

    assert result.final_severity == "high"
    assert assessment.capped is True
    assert "capped at highest severity" in assessment.rationale


def test_stacked_factors_capped_from_low_severity_as_well():
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(
            name="hostile",
            public_exposed=True,
            has_high_privilege_subject=True,
            persistence=True,
        )
    )
    finding = FakeFinding(base="low")

    result = recalculate_severity(finding, reg)

    assert result.final_severity == "high"
    assert result.assessments[0].capped is True


def test_same_finding_in_multiple_environments_worst_case_wins():
    # Boundary: one finding is described by more than one environment context.
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(name="internal", public_exposed=False, locations=["10.0.0.1:6443"])
    )
    reg.register_context(
        EnvironmentContext(
            name="dmz",
            public_exposed=True,
            has_high_privilege_subject=True,
            locations=["10.0.0.1:6443"],
        )
    )
    finding = FakeFinding(base="low")

    result = recalculate_severity(finding, reg)

    assert {assessment.environment for assessment in result.assessments} == {"internal", "dmz"}
    # internal keeps low, dmz reaches high: worst case wins.
    assert result.final_severity == "high"
    assert "internal" in result.rationale and "dmz" in result.rationale


def test_location_specific_context_does_not_leak_to_other_findings():
    reg = fresh_registry()
    reg.register_context(EnvironmentContext(name="dmz", public_exposed=True, locations=["10.0.0.1:6443"]))
    exposed = FakeFinding(location="10.0.0.1:6443", base="low")
    internal = FakeFinding(vid="KHV051", location="192.168.0.5:10250", base="low")

    assert recalculate_severity(exposed, reg).final_severity == "medium"
    internal_result = recalculate_severity(internal, reg)
    assert internal_result.final_severity == "low"
    assert internal_result.assessments[0].environment == severity.DEFAULT_ENVIRONMENT_NAME


def test_manual_override_wins_over_calculated_severity():
    # Boundary: a manual override always takes precedence over context math.
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(name="hostile", public_exposed=True, has_high_privilege_subject=True, persistence=True)
    )
    reg.register_override(SeverityOverride(severity="low", vid="KHV050", reason="accepted risk SEC-123"))
    finding = FakeFinding(base="high")

    result = recalculate_severity(finding, reg)

    assert result.final_severity == "low"
    assert result.overridden is True
    assert result.assessments == []
    assert "SEC-123" in result.rationale


def test_override_can_raise_severity_and_match_by_name_and_location():
    reg = fresh_registry()
    reg.register_override(
        SeverityOverride(severity="high", name="Access to K8s API Server", location="10.0.0.1:6443")
    )
    matched = FakeFinding(base="low")
    unmatched = FakeFinding(vid="KHV099", name="Other", location="10.0.0.2:6443", base="low")

    assert recalculate_severity(matched, reg).final_severity == "high"
    assert recalculate_severity(unmatched, reg).final_severity == "low"


def test_invalid_override_severity_is_rejected():
    reg = fresh_registry()
    try:
        reg.register_override(SeverityOverride(severity="critical", vid="KHV050"))
    except ValueError:
        return
    raise AssertionError("invalid override severity must raise ValueError")


def test_recalculate_all_is_idempotent_and_attaches_result():
    reg = fresh_registry()
    reg.register_context(EnvironmentContext(name="prod", public_exposed=True))
    findings = [FakeFinding(base="low"), FakeFinding(vid="KHV051", base="medium")]

    recalculate_all(findings, reg)
    first_pass = [finding.context_severity.final_severity for finding in findings]
    recalculate_all(findings, reg)
    second_pass = [finding.context_severity.final_severity for finding in findings]

    assert first_pass == second_pass == ["medium", "high"]


def test_recalculation_dict_exposes_basis_and_factors():
    reg = fresh_registry()
    reg.register_context(EnvironmentContext(name="prod", public_exposed=True, persistence=True))
    result = recalculate_severity(FakeFinding(base="low"), reg)

    payload = result.as_dict()

    assert payload["base_severity"] == "low"
    assert payload["final_severity"] == "high"
    assert payload["overridden"] is False
    assert payload["context_factors"][0]["environment"] == "prod"
    assert payload["context_factors"][0]["capped"] is False
    assert payload["basis"] == result.rationale


def test_load_context_file_registers_contexts_and_overrides(tmp_path):
    context_file = tmp_path / "context.json"
    context_file.write_text(
        json.dumps(
            {
                "contexts": [
                    {
                        "name": "dmz",
                        "public_exposed": True,
                        "has_high_privilege_subject": False,
                        "persistence": None,
                        "locations": ["10.0.0.1:6443"],
                    }
                ],
                "overrides": [
                    {"severity": "low", "vid": "KHV050", "reason": "risk accepted"}
                ],
            }
        )
    )
    reg = fresh_registry()
    load_context_file(str(context_file), reg)

    finding = FakeFinding(base="medium")
    result = recalculate_severity(finding, reg)

    assert result.overridden is True
    assert result.final_severity == "low"


def test_recalculating_10k_findings_is_faster_than_300ms():
    # Performance gate: 10k findings, including multiple environments and
    # overrides, must be recalculated in under 300 ms.
    reg = fresh_registry()
    reg.register_context(
        EnvironmentContext(
            name="dmz",
            public_exposed=True,
            has_high_privilege_subject=True,
            persistence=True,
            locations=[f"10.0.0.{index % 250}:6443" for index in range(500)],
        )
    )
    reg.register_context(
        EnvironmentContext(name="global", public_exposed=False, has_high_privilege_subject=False)
    )
    reg.register_override(SeverityOverride(severity="low", vid="KHV002"))
    findings = [
        FakeFinding(
            vid="KHV002" if index % 100 == 0 else f"KHV{500 + index % 50}",
            name=f"Finding {index}",
            location=f"10.0.0.{index % 250}:6443",
            base=("low", "medium", "high")[index % 3],
        )
        for index in range(10000)
    ]

    start = time.perf_counter()
    recalculate_all(findings, reg)
    elapsed_ms = (time.perf_counter() - start) * 1000

    assert elapsed_ms < 300, f"recalculation took {elapsed_ms:.1f} ms"
    assert all(hasattr(finding, "context_severity") for finding in findings)
