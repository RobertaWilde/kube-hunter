"""
Stdlib-only verification harness for the severity recalculation feature.

The project's canonical test runner is pytest (tests/modules/test_severity.py
and tests/modules/test_reporter_severity.py). This standalone harness exists
for environments where the dev dependencies cannot be installed and emulates
the small subset of pytest fixtures (monkeypatch, tmp_path) the tests use.
"""
import importlib.util
import pathlib
import sys
import tempfile
import types


def install_optional_dependency_stubs():
    """Stub third-party deps unavailable in this sandbox."""
    if "ruamel" not in sys.modules:
        ruamel = types.ModuleType("ruamel")
        ruamel_yaml = types.ModuleType("ruamel.yaml")

        class YAML:
            def dump(self, data, stream):
                import json

                stream.write(json.dumps(data))

        ruamel_yaml.YAML = YAML
        ruamel.yaml = ruamel_yaml
        sys.modules["ruamel"] = ruamel
        sys.modules["ruamel.yaml"] = ruamel_yaml

    if "prettytable" not in sys.modules:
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

    for missing_module in ("netaddr", "pyroute2", "pluggy", "kubernetes"):
        if missing_module not in sys.modules:
            sys.modules[missing_module] = types.ModuleType(missing_module)
    netaddr = sys.modules["netaddr"]
    netaddr.IPNetwork = type("IPNetwork", (), {})
    netaddr.IPAddress = type("IPAddress", (), {})
    netaddr.AddrFormatError = type("AddrFormatError", (Exception,), {})


install_optional_dependency_stubs()


class MonkeyPatch:
    def __init__(self):
        self._restores = []

    def setattr(self, target, name=None, value=None):
        if isinstance(target, str):
            if value is None:
                # pytest form: monkeypatch.setattr("dotted.path", value)
                value = name
            target_path, attr = target.rsplit(".", 1)
            __import__(target_path, fromlist=[attr])
            target_obj = sys.modules[target_path]
            original = getattr(target_obj, attr)
            setattr(target_obj, attr, value)
            self._restores.append((target_obj, attr, original))
        else:
            original = getattr(target, name)
            setattr(target, name, value)
            self._restores.append((target, name, original))

    def undo(self):
        for obj, name, original in reversed(self._restores):
            setattr(obj, name, original)
        self._restores = []


def load_module(relative_path):
    spec = importlib.util.spec_from_file_location(pathlib.Path(relative_path).stem, relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    failures = []
    for relative_path in ("tests/modules/test_severity.py", "tests/modules/test_reporter_severity.py"):
        module = load_module(relative_path)
        test_functions = [
            (name, obj)
            for name, obj in vars(module).items()
            if name.startswith("test_") and callable(obj)
        ]
        for name, test in test_functions:
            kwargs = {}
            if "monkeypatch" in test.__code__.co_varnames:
                kwargs["monkeypatch"] = MonkeyPatch()
            if "tmp_path" in test.__code__.co_varnames:
                kwargs["tmp_path"] = pathlib.Path(tempfile.mkdtemp())
            try:
                test(**kwargs)
                print(f"PASS {relative_path}::{name}")
            except Exception as exc:  # noqa: BLE001
                failures.append((relative_path, name, exc))
                print(f"FAIL {relative_path}::{name}: {type(exc).__name__}: {exc}")
            finally:
                if "monkeypatch" in kwargs:
                    kwargs["monkeypatch"].undo()

    if failures:
        print(f"\n{len(failures)} test(s) failed")
        sys.exit(1)
    print("\nAll severity checks passed")


if __name__ == "__main__":
    main()
