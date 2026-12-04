"""Python version compatibility guards (audit item 5 / S10).

Python 3.14 evaluates annotations lazily, so a name used only in an annotation
(e.g. an un-imported `Tuple`) goes unnoticed there but raises NameError at import
time on Python <= 3.13. These checks catch that, plus syntax newer than 3.11.
"""

import ast
import importlib
import inspect
import typing
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent
REPO = BACKEND.parent
APP_MODULES = [
    "app.config", "app.crypto", "app.schemas", "app.audit_log", "app.device_registry",
    "app.replay_protection", "app.sensor_service", "app.authentication_service", "app.main",
]
MIN_PYTHON = (3, 11)


def _functions(module):
    for name, obj in vars(module).items():
        if inspect.isfunction(obj) and obj.__module__ == module.__name__:
            yield name, obj
        elif inspect.isclass(obj) and obj.__module__ == module.__name__:
            for attr, member in vars(obj).items():
                if inspect.isfunction(member):
                    yield f"{name}.{attr}", member


@pytest.mark.parametrize("module_name", APP_MODULES)
def test_item5_all_annotations_resolve(module_name):
    module = importlib.import_module(module_name)
    failures = []
    for qualname, func in _functions(module):
        try:
            typing.get_type_hints(func)
        except Exception as exc:  # NameError on an un-imported annotation name
            failures.append(f"{qualname}: {type(exc).__name__}: {exc}")
    assert not failures, failures


def test_item5_sources_parse_with_minimum_supported_grammar():
    sources = [p for d in ("app", "tests") for p in (BACKEND / d).rglob("*.py")]
    sources += list((REPO / "simulator").rglob("*.py"))
    sources += list((REPO / "gateway").rglob("*.py"))
    sources += list((REPO / "scripts").rglob("*.py"))
    errors = []
    for path in sources:
        try:
            ast.parse(path.read_text(encoding="utf-8"), feature_version=MIN_PYTHON)
        except SyntaxError as exc:
            errors.append(f"{path.relative_to(REPO)}:{exc.lineno} {exc.msg}")
    assert sources and not errors, errors
