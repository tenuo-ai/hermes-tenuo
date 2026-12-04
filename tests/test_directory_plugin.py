"""The repo root must load as a Hermes *directory* plugin.

``hermes plugins install tenuo-ai/hermes-tenuo`` clones the repo into
``~/.hermes/plugins/hermes-tenuo/`` and Hermes imports ``<dir>/__init__.py``
by path (``importlib.util.spec_from_file_location`` with the directory as
the package path). This mirrors that loader exactly.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_as_hermes_does(module_name: str = "hermes_plugins.hermes_tenuo_test"):
    init_file = ROOT / "__init__.py"
    assert init_file.is_file(), "repo root needs __init__.py for hermes plugins install"
    spec = importlib.util.spec_from_file_location(
        module_name, init_file, submodule_search_locations=[str(ROOT)]
    )
    module = importlib.util.module_from_spec(spec)
    module.__package__ = module_name
    module.__path__ = [str(ROOT)]
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(module_name, None)
    return module


def test_root_init_exposes_register():
    module = _load_as_hermes_does()
    assert callable(module.register)
    import hermes_tenuo
    assert module.register is hermes_tenuo.register


def test_root_init_registers_hooks_and_skill(monkeypatch, tmp_path):
    from tests.test_integration_smoke import MockCtx
    from tests.test_config import FakeCtx  # noqa: F401
    module = _load_as_hermes_does()
    ctx = MockCtx()
    monkeypatch.setattr("hermes_tenuo._config._get_plugin_entry", lambda _ctx: {})
    for var in ("TENUO_WARRANT", "TENUO_CONNECT_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    module.register(ctx)
    # Unconfigured install: the plugin still registers its skill and does not crash.
    assert "tenuo-scope" in ctx.skills


def test_plugin_yaml_declares_tenuo_dependency():
    text = (ROOT / "plugin.yaml").read_text()
    assert "python_dependencies" in text and "tenuo>=0.3.10,<0.4" in text


def _fake_registry(monkeypatch, enforcement: bool, denied: bool):
    """Stand in for Hermes's ``tools.registry``, with or without registry enforcement."""
    from types import ModuleType

    class Registry:
        def __init__(self):
            self.installed = []

    if enforcement:
        Registry.set_enforcement_fn = lambda self, fn: self.installed.append(fn)
    module = ModuleType("tools.registry")
    module.registry = Registry()
    if denied:
        module.EnforcementDenied = type("EnforcementDenied", (Exception,), {})
    package = ModuleType("tools")
    package.__path__ = []
    package.registry = module
    monkeypatch.setitem(sys.modules, "tools", package)
    monkeypatch.setitem(sys.modules, "tools.registry", module)
    return module


def _conflicting_load(monkeypatch, tmp_path):
    from types import ModuleType
    stale = ModuleType('hermes_tenuo')
    stale.__file__ = str(tmp_path / 'old' / '__init__.py')
    monkeypatch.setitem(sys.modules, 'hermes_tenuo', stale)
    module = _load_as_hermes_does()
    assert sys.modules['hermes_tenuo'] is stale, "the two installations are never mixed"
    return module


def test_directory_blocks_every_call_when_another_install_is_loaded(monkeypatch, tmp_path):
    """A second installation must not leave Hermes running without the plugin."""
    from tests.test_integration_smoke import MockCtx
    registry = _fake_registry(monkeypatch, enforcement=False, denied=False)
    module = _conflicting_load(monkeypatch, tmp_path)
    ctx = MockCtx()
    module.register(ctx)
    verdict = ctx.call_hook("pre_tool_call", tool_name="terminal", args={"command": "id"})
    assert verdict["action"] == "block"
    assert "installation conflict" in verdict["message"]
    assert str(tmp_path / 'old') in verdict["message"] and str(ROOT) in verdict["message"]
    assert ctx.call_hook("pre_tool_call", tool_name="memory", args={})["action"] == "block"
    assert registry.registry.installed == []


@pytest.mark.parametrize("denied", [True, False])
def test_directory_conflict_also_denies_through_the_registry(monkeypatch, tmp_path, denied):
    """Where Hermes offers registry enforcement, the conflict blocks there and in the hook."""
    from tests.test_integration_smoke import MockCtx
    registry = _fake_registry(monkeypatch, enforcement=True, denied=denied)
    module = _conflicting_load(monkeypatch, tmp_path)
    ctx = MockCtx()
    module.register(ctx)
    assert len(registry.registry.installed) == 1
    expected = registry.EnforcementDenied if denied else PermissionError
    with pytest.raises(expected) as raised:
        registry.registry.installed[0]("terminal", {"command": "id"}, session_id="s1")
    assert str(tmp_path / 'old') in str(raised.value) and str(ROOT) in str(raised.value)
    assert ctx.call_hook("pre_tool_call", tool_name="terminal", args={})["action"] == "block"


def _package_modules():
    return {n: m for n, m in sys.modules.items() if n == "hermes_tenuo" or n.startswith("hermes_tenuo.")}


@pytest.fixture
def load_copy(tmp_path, monkeypatch):
    """Load hermes_tenuo from a copy of this checkout, as an enabled plugin's managed install does.

    Afterwards every module the copy brought in is dropped and this checkout's
    own modules are put back, so later tests never see a mix of the two.
    """
    import shutil
    before = _package_modules()

    def load(change=None):
        copy = tmp_path / "plugin-sources" / "hermes-tenuo-copy"
        shutil.copytree(ROOT / "hermes_tenuo", copy / "hermes_tenuo",
                        ignore=shutil.ignore_patterns("__pycache__"))
        if change:
            change(copy / "hermes_tenuo")
        for name in _package_modules():
            del sys.modules[name]
        monkeypatch.syspath_prepend(str(copy))
        import hermes_tenuo
        assert Path(hermes_tenuo.__file__).resolve().parent == (copy / "hermes_tenuo").resolve()
        return hermes_tenuo

    yield load
    for name in _package_modules():
        del sys.modules[name]
    sys.modules.update(before)


def _edit_version(pkg):
    version = pkg / "_version.py"
    version.write_text(version.read_text() + "\n# changed\n")


def _edit_skill(pkg):
    skill = pkg / "skills" / "tenuo-scope" / "SKILL.md"
    skill.write_text(skill.read_text() + "\nchanged\n")


def _add_stray_files(pkg):
    (pkg / ".DS_Store").write_bytes(b"\0")
    (pkg / "cli.py~").write_text("backup")
    (pkg / "hands" / ".ruff_cache").mkdir()
    (pkg / "hands" / ".ruff_cache" / "CACHEDIR.TAG").write_text("cache")
    (pkg / ".pytest_cache" / "v").mkdir(parents=True)
    (pkg / ".pytest_cache" / "README.md").write_text("cache")
    (pkg / ".pytest_cache" / "v" / "stale.py").write_text("cache")
    (pkg / "README.md").write_text("notes")


@pytest.mark.parametrize("change", [None, _add_stray_files])
def test_directory_reuses_a_managed_copy_with_the_same_code(monkeypatch, load_copy, change):
    """The same code loaded from Hermes's managed copy is not a conflict, whatever else lies beside it."""
    from tests.test_integration_smoke import MockCtx
    loaded = load_copy(change)
    module = _load_as_hermes_does()
    assert module.register is loaded.register
    ctx = MockCtx()
    monkeypatch.setattr("hermes_tenuo._config._get_plugin_entry", lambda _ctx: {})
    for var in ("TENUO_WARRANT", "TENUO_CONNECT_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    module.register(ctx)
    assert "tenuo-scope" in ctx.skills


def _blocked(module):
    from tests.test_integration_smoke import MockCtx
    ctx = MockCtx()
    module.register(ctx)
    verdict = ctx.call_hook("pre_tool_call", tool_name="terminal", args={"command": "id"})
    return verdict["action"] == "block" and "installation conflict" in verdict["message"]


def test_directory_blocks_a_managed_copy_with_different_code(monkeypatch, load_copy):
    """A copy that differs by one byte is still another installation."""
    _fake_registry(monkeypatch, enforcement=False, denied=False)
    load_copy(_edit_version)
    assert _blocked(_load_as_hermes_does())


def test_directory_blocks_a_copy_it_cannot_compare(monkeypatch, load_copy):
    """A failed comparison blocks; it never leaves the plugin unloaded."""
    _fake_registry(monkeypatch, enforcement=False, denied=False)
    load_copy()

    def unreadable(self):
        raise UnicodeError("cannot read")

    monkeypatch.setattr(Path, "read_bytes", unreadable)
    assert _blocked(_load_as_hermes_does())


def test_a_directory_without_code_has_no_digest(tmp_path):
    """Two unreadable or empty trees must not compare as the same package."""
    from hermes_tenuo import cli
    shim = _load_as_hermes_does()
    (tmp_path / "empty").mkdir()
    for digest in (shim._package_digest, cli._package_digest):
        assert digest(tmp_path / "missing") is None
        assert digest(tmp_path / "empty") is None


def test_doctor_compares_packages_as_the_directory_loader_does(tmp_path):
    """Doctor keeps its own copy of the comparison; the two must agree."""
    import shutil
    from hermes_tenuo import cli
    shim = _load_as_hermes_does()
    package = ROOT / "hermes_tenuo"
    assert shim._package_digest(package) == cli._package_digest(package) is not None
    # Besides Python sources the package ships only what package-data names.
    assert 'hermes_tenuo = ["skills/*/SKILL.md"]' in (ROOT / "pyproject.toml").read_text(), \
        "package-data changed: compare the new files in both digests"
    for change in (_add_stray_files, _edit_version, _edit_skill):
        copy = tmp_path / change.__name__ / "hermes_tenuo"
        shutil.copytree(package, copy, ignore=shutil.ignore_patterns("__pycache__"))
        change(copy)
        assert shim._package_digest(copy) == cli._package_digest(copy)
        assert (shim._package_digest(copy) == shim._package_digest(package)) is (change is _add_stray_files)


def test_directory_reuses_itself_when_already_loaded():
    first = _load_as_hermes_does()
    second = _load_as_hermes_does("hermes_plugins.hermes_tenuo_again")
    assert first.register is second.register


def test_directory_ignores_unloaded_stale_package(tmp_path):
    """A stale distribution on sys.path must not override the chosen checkout."""
    import subprocess
    stale = tmp_path / 'hermes_tenuo'
    stale.mkdir()
    (stale / '__init__.py').write_text("raise AssertionError('stale package imported')")
    code = f'''
import importlib.util, sys
from pathlib import Path
sys.path.insert(0, {str(tmp_path)!r})
spec = importlib.util.spec_from_file_location('selected_plugin', {str(ROOT / '__init__.py')!r})
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assert Path(module._pkg.__file__).resolve() == Path({str(ROOT / 'hermes_tenuo/__init__.py')!r}).resolve()
from hermes_tenuo.hands import device
'''
    subprocess.run([sys.executable, '-c', code], cwd=tmp_path, check=True)
