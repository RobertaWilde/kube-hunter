# flake8: noqa: E402
"""Integration of context severity recalculation with the report pipeline."""
import json
import sys
import types

from kube_hunter.conf import Config, set_config

set_config(Config())

# The runtime environment used for these unit tests may not ship PrettyTable.
# A minimal stub keeps the plain reporter importable while preserving the table
# construction behaviour exercised below.
try:
    import prettytable  # noqa: F401
except ModuleNotFoundError:
    prettytable_stub = types.ModuleType("prettytable")

    class PrettyTable:
        def __init__(self, column_names=None, hrules=None):
            self.column_names = column_names or []
            self.rows = []
            self.align = ""
            self.max_width = 0
            self.padding_width = 0
            self.sortby = ""
            self.reversesort = False
            self.header_style = ""

        def add_row(self, row):
            self.rows.append(row)

        def __str__(self):
            lines = [" | ".join(self.column_names)]
            lines.extend(" | ".join(str(cell) for cell in row) for row in self.rows)
            return "\n".join(lines)

    prettytable_stub.PrettyTable = PrettyTable
    prettytable_stub.ALL = 1
    sys.modules["prettytable"] = prettytable_stub

from kube_hunter.modules.report import severity
from kube_hunter.modules.report.base import BaseReporter
from kube_hunter.modules.report.plain import PlainReporter
from kube_hunter.modules.report.json import JSONReporter
from kube_hunter.modules.report.collector import vulnerabilities as collected_vulnerabilities
from kube_hunter.modules.report.severity import (
    EnvironmentContext,
    SeverityOverride,
    recalculate_all,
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
    def __init__(self, vid="KHV050", name="Access to K8s API Server", location="10.0.0.1:6443", base="medium"):
        self._vid = vid
        self._name = name
        self._location = location
        self._base = base
        self.category = FakeCategory
        self.evidence = "token=abc"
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


def _seed_findings(monkeypatch_findings, reg):
    findings = [
        FakeFinding(base="low"),
        FakeFinding(vid="KHV051", name="Kubelet read access", location="192.168.0.5:10250", base="medium"),
    ]
    recalculate_all(findings, reg)
    monkeypatch_findings.clear()
    monkeypatch_findings.extend(findings)
    return findings


def test_base_report_keeps_original_severity_and_adds_context_fields(monkeypatch):
    reg = severity.SeverityRegistry()
    reg.register_context(
        EnvironmentContext(
            name="dmz",
            public_exposed=True,
            has_high_privilege_subject=True,
            locations=["10.0.0.1:6443"],
        )
    )
    findings = _seed_findings(collected_vulnerabilities, reg)
    monkeypatch.setattr(
        "kube_hunter.modules.report.base.vulnerabilities",
        collected_vulnerabilities,
    )

    report = BaseReporter().get_report(statistics=False)

    entry = report["vulnerabilities"][0]
    # Backwards compatible: original static severity field is untouched.
    assert entry["severity"] == "low"
    assert entry["context_severity"] == "high"
    assert entry["severity_overridden"] is False
    assert entry["context_factors"][0]["environment"] == "dmz"
    assert "public exposure" in entry["severity_basis"]
    # The dedicated finding -> context factors -> final severity table exists.
    table = report["contextual_severities"]
    assert [row["vid"] for row in table] == [findings[0].get_vid(), findings[1].get_vid()]
    assert table[0]["base_severity"] == "low"
    assert table[0]["final_severity"] == "high"


def test_json_report_contains_recalculated_severity(monkeypatch):
    reg = severity.SeverityRegistry()
    reg.register_override(SeverityOverride(severity="low", vid="KHV050", reason="accepted"))
    _seed_findings(collected_vulnerabilities, reg)
    monkeypatch.setattr("kube_hunter.modules.report.base.vulnerabilities", collected_vulnerabilities)

    payload = json.loads(JSONReporter().get_report(statistics=False))

    assert payload["vulnerabilities"][0]["severity"] == "low"
    assert payload["vulnerabilities"][0]["context_severity"] == "low"
    assert payload["vulnerabilities"][0]["severity_overridden"] is True
    assert payload["contextual_severities"][0]["basis"].startswith("manually overridden")


def test_plain_report_renders_contextual_severity_table(monkeypatch):
    reg = severity.SeverityRegistry()
    reg.register_context(EnvironmentContext(name="dmz", public_exposed=True))
    _seed_findings(collected_vulnerabilities, reg)
    monkeypatch.setattr("kube_hunter.modules.report.base.vulnerabilities", collected_vulnerabilities)
    monkeypatch.setattr("kube_hunter.modules.report.plain.vulnerabilities", collected_vulnerabilities)
    monkeypatch.setattr("kube_hunter.modules.report.plain.services", [])
    monkeypatch.setattr("kube_hunter.modules.report.plain.hunters", {})

    output = PlainReporter().get_report(statistics=False)

    assert "Contextual Severities" in output
    assert "Base Severity" in output and "Context Factors" in output and "Final Severity" in output
    assert "dmz" in output
