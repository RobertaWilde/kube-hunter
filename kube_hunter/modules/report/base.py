from kube_hunter.core.types import Discovery
from kube_hunter.modules.report.severity import recalculate_severity
from kube_hunter.modules.report.collector import (
    services,
    vulnerabilities,
    hunters,
    services_lock,
    vulnerabilities_lock,
)

BASE_KB_LINK = "https://avd.aquasec.com/"
FULL_KB_LINK = "https://avd.aquasec.com/kube-hunter/{vid}/"


class BaseReporter:
    @staticmethod
    def _recalculation_for(vuln):
        # The report pipeline runs a single recalculation pass and attaches the
        # result. Fall back to an on-demand recalculation only when a reporter is
        # used outside of that pipeline (e.g. direct programmatic usage).
        recalculation = getattr(vuln, "context_severity", None)
        if recalculation is None:
            recalculation = recalculate_severity(vuln)
        return recalculation

    def get_nodes(self):
        nodes = list()
        node_locations = set()
        with services_lock:
            for service in services:
                node_location = str(service.host)
                if node_location not in node_locations:
                    nodes.append({"type": "Node/Master", "location": node_location})
                    node_locations.add(node_location)
        return nodes

    def get_services(self):
        with services_lock:
            return [
                {"service": service.get_name(), "location": f"{service.host}:{service.port}{service.get_path()}"}
                for service in services
            ]

    def get_vulnerabilities(self):
        with vulnerabilities_lock:
            report_vulnerabilities = []
            for vuln in vulnerabilities:
                recalculation = self._recalculation_for(vuln)
                recalculation_dict = recalculation.as_dict()
                report_vulnerabilities.append(
                    {
                        "location": vuln.location(),
                        "vid": vuln.get_vid(),
                        "category": vuln.category.get_name(),
                        # Original static severity is preserved unchanged for
                        # backwards compatibility with existing consumers.
                        "severity": vuln.get_severity(),
                        "vulnerability": vuln.get_name(),
                        "description": vuln.explain(),
                        "evidence": str(vuln.evidence),
                        "avd_reference": FULL_KB_LINK.format(vid=vuln.get_vid().lower()),
                        "hunter": vuln.hunter.get_name(),
                        # Environment-context recalculation additions.
                        "context_severity": recalculation.final_severity,
                        "severity_overridden": recalculation.overridden,
                        "context_factors": recalculation_dict["context_factors"],
                        "severity_basis": recalculation.rationale,
                    }
                )
            return report_vulnerabilities

    def get_contextual_severities(self):
        """Return the finding -> context factors -> final severity table rows."""
        with vulnerabilities_lock:
            rows = []
            for vuln in vulnerabilities:
                recalculation = self._recalculation_for(vuln)
                recalculation_dict = recalculation.as_dict()
                rows.append(
                    {
                        "vid": vuln.get_vid(),
                        "vulnerability": vuln.get_name(),
                        "location": vuln.location(),
                        "base_severity": recalculation.base_severity,
                        "context_factors": recalculation_dict["context_factors"],
                        "final_severity": recalculation.final_severity,
                        "severity_overridden": recalculation.overridden,
                        "basis": recalculation.rationale,
                    }
                )
            return rows

    def get_hunter_statistics(self):
        hunters_data = []
        for hunter, docs in hunters.items():
            if Discovery not in hunter.__mro__:
                name, doc = hunter.parse_docs(docs)
                hunters_data.append(
                    {"name": name, "description": doc, "vulnerabilities": hunter.publishedVulnerabilities}
                )
        return hunters_data

    def get_report(self, *, statistics, **kwargs):
        report = {
            "nodes": self.get_nodes(),
            "services": self.get_services(),
            "vulnerabilities": self.get_vulnerabilities(),
            "contextual_severities": self.get_contextual_severities(),
        }

        if statistics:
            report["hunter_statistics"] = self.get_hunter_statistics()

        return report
