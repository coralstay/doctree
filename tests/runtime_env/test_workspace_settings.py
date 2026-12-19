# ---
# title: test_workspace_settings
# description: 런타임 환경 설정과 프로젝트 대칭 구조·스냅샷 격리의 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-19'
# ---
# [왜] 런타임 설정, Code Complete 2 피트니스 한도(<=65줄·<=7파라미터·<=3중첩), 순환참조 0건 및 동시성/장애 내성을 검증한다.
#   참고: 『Building Evolutionary Architectures 2판』 Ch.2(자동 Fitness Function), 『Code Complete 2』 Ch.7, 『리팩터링 2판』.
# [동작] 1:1 미러 대칭, __slots__, 불변 전역, 순환 import 0건, CLI 가드 전수 검사, CC-1 동시성, FI-2/FI-5 장애 테스트를 실행한다.
# [확인] pytest 및 python3 -B -m unittest tests/runtime_env/test_workspace_settings.py 모두 통과.
# [한계] root 권한 환경에서는 chmod 0o000 권한 거부 테스트(FI-2)가 자동 건너뛰어진다.
"""런타임 환경 설정(doctree.runtime_env.workspace_settings) 및 프로젝트 대칭 구조·스냅샷 격리 검증."""
import ast
import dataclasses
import importlib
import os
import subprocess
import unicodedata
import unittest
from pathlib import Path
from types import MappingProxyType

import hypothesis

import doctree.runtime_env.workspace_settings as settings
from doctree.runtime_env.workspace_settings import (
    BASE_DIR,
    DEFAULT_TOC_CHAPTER,
    WorkspaceSettings,
    build_default_toc_entry,
    format_record_path,
    normalize_nfc,
    sanitize_dot_label,
)

ROOT = Path(__file__).resolve().parents[2]
_CONTROL_FLOW_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)


def _max_control_nesting(node: ast.AST, current: int = 0) -> int:
    """AST 노드의 최대 제어문(if/for/while/try) 중첩 깊이를 계산한다(elif 체인은 동일 깊이로 평탄화)."""
    best = current
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        is_elif = isinstance(node, ast.If) and isinstance(child, ast.If) and node.orelse == [child]
        next_depth = current if is_elif else current + int(isinstance(child, _CONTROL_FLOW_NODES))
        best = max(best, _max_control_nesting(child, next_depth))
    return best


def _iter_routine_nodes(root_dir: Path) -> list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """지정 디렉터리 하위 모든 파이썬 파일에서 함수·비동기 함수 AST 노드를 추출한다."""
    routines: list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for py_file in sorted(root_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        routines.extend(
            (py_file, node)
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return routines


class TestSettings(unittest.TestCase):
    def test_base_dir_path(self):
        self.assertIsInstance(BASE_DIR, Path)
        self.assertTrue(BASE_DIR.exists())
        self.assertEqual(BASE_DIR, ROOT)

    def test_workspace_settings_is_frozen_slotted_dataclass(self):
        """WorkspaceSettings는 불변(frozen) + slots 기반 데이터클래스이며 from_env()로 격리 생성된다."""
        env_input = {
            "DOCTREE_SNAPSHOTS_DIR": "/tmp/custom-snaps",
            "GOOGLE_SERVICE_ACCOUNT_FILE": "/tmp/sa.json",
            "GOOGLE_DRIVE_FOLDER_ID": "folder-xyz",
            "DOCTREE_CATEGORY_TREE_FILE": "/tmp/cats.yaml",
            "DOCTREE_CONTENT_CATEGORY_MAP_FILE": "/tmp/assigns.yaml",
            "DOCTREE_PROJECT_LAYOUT_PROFILES_FILE": "/tmp/layout.yaml",
            "FREERIDE_WORKSPACE_DIR": "/tmp/ws",
            "VIRUSTOTAL_API_KEY": "vt-secret",
        }
        cfg = WorkspaceSettings.from_env(env=env_input, base_dir=ROOT)
        env_input["DOCTREE_SNAPSHOTS_DIR"] = "/tmp/mutated-after"
        self.assertEqual(cfg.base_dir, ROOT)
        self.assertEqual(cfg.snapshots_dir, "/tmp/custom-snaps")
        self.assertEqual(cfg.vt_cache_file, "/tmp/custom-snaps/.vt_cache.json")
        self.assertEqual(cfg.local_contents_cache_file, "/tmp/custom-snaps/.local_contents_cache.json")
        self.assertEqual(cfg.google_service_account_file, "/tmp/sa.json")
        self.assertEqual(cfg.google_drive_folder_id, "folder-xyz")
        self.assertEqual(cfg.category_tree_file, "/tmp/cats.yaml")
        self.assertEqual(cfg.content_category_map_file, "/tmp/assigns.yaml")
        self.assertEqual(cfg.project_layout_profiles_file, "/tmp/layout.yaml")
        self.assertEqual(cfg.workspace_dir, Path("/tmp/ws"))
        self.assertEqual(cfg.virustotal_api_key, "vt-secret")
        self.assertNotIn("vt-secret", repr(cfg))
        self.assertTrue(hasattr(WorkspaceSettings, "__slots__"))
        self.assertFalse(hasattr(cfg, "__dict__"))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            cfg.snapshots_dir = "/tmp/mutated"  # type: ignore[misc]
        for bad_chunk in (0, -1, True):
            with self.assertRaises(ValueError):
                settings.compute_sha256(__file__, chunk_size=bad_chunk)  # type: ignore[arg-type]
        self.assertEqual(settings.normalize_nfc(None), "")
        self.assertEqual(settings.normalize_nfc(0), "0")
        self.assertEqual(settings.normalize_nfc(False), "False")
        self.assertEqual(settings.format_record_path({"folder_path": "   /  ", "name": "a.pdf"}), "a.pdf")
        self.assertEqual(settings.sanitize_dot_label("A|{B}<C>\u200b"), "A/(B)[C] ")

    def test_all_domain_classes_define_explicit_memory_slots(self):
        """src/doctree/ 내 모든 클래스(StrEnum·TypedDict 제외)는 __slots__ 또는 slots=True를 명시하여 불필요한 슬롯 낭비를 막는다."""
        pkg_root = ROOT / "src" / "doctree"
        for py_file in sorted(pkg_root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue
                bases = {ast.unparse(b) for b in node.bases}
                if bases & {"StrEnum", "TypedDict"}:
                    continue
                decorators = [ast.unparse(d) for d in node.decorator_list]
                has_dataclass_slots = any("slots=True" in dec for dec in decorators)
                has_explicit_slots = any(
                    isinstance(stmt, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "__slots__" for t in stmt.targets)
                    for stmt in node.body
                )
                self.assertTrue(
                    has_dataclass_slots or has_explicit_slots,
                    f"{py_file.name}:{node.lineno} class {node.name} must define __slots__ or @dataclass(..., slots=True)",
                )

    def test_all_routines_respect_code_complete_parameter_and_statement_bounds(self):
        """전 함수·메서드는 매개변수 7개 이하·제어문 중첩 3단 이하·도메인 루틴 길이 65줄 이하(Code Complete 2 Ch.7)를 준수한다."""
        pkg_root = ROOT / "src" / "doctree"
        for py_file, node in _iter_routine_nodes(pkg_root) + _iter_routine_nodes(ROOT / "tests"):
            param_count = (
                len(node.args.posonlyargs)
                + len(node.args.args)
                + len(node.args.kwonlyargs)
                + int(node.args.vararg is not None)
                + int(node.args.kwarg is not None)
            )
            self.assertLessEqual(
                param_count,
                7,
                f"{py_file.name}:{node.lineno} {node.name}() has {param_count} parameters (> 7)",
            )
            if not py_file.is_relative_to(pkg_root):
                continue
            nesting = _max_control_nesting(node)
            self.assertLessEqual(
                nesting,
                3,
                f"{py_file.name}:{node.lineno} {node.name}() has control nesting depth {nesting} (> 3)",
            )
            line_span = (node.end_lineno or node.lineno) - node.lineno + 1
            self.assertLessEqual(
                line_span,
                65,
                f"{py_file.name}:{node.lineno} {node.name}() spans {line_span} lines (> 65)",
            )

    def test_dotenv_import_error_fallback(self):
        """python-dotenv가 없어도 workspace_settings가 정상 로드된다."""
        import sys

        saved = sys.modules.get("dotenv")
        try:
            sys.modules["dotenv"] = None  # type: ignore[assignment]
            importlib.reload(settings)
            self.assertEqual(settings.BASE_DIR, ROOT)
        finally:
            if saved is not None:
                sys.modules["dotenv"] = saved
            else:
                sys.modules.pop("dotenv", None)
            importlib.reload(settings)

    def test_snapshots_dir_default_and_env(self):
        """SNAPSHOTS_DIR 기본값은 <repo>/snapshots이고 DOCTREE_SNAPSHOTS_DIR로 바꿀 수 있다."""
        old = os.environ.pop("DOCTREE_SNAPSHOTS_DIR", None)
        try:
            importlib.reload(settings)
            self.assertEqual(Path(settings.SNAPSHOTS_DIR), settings.BASE_DIR / "snapshots")
            os.environ["DOCTREE_SNAPSHOTS_DIR"] = "/tmp/x-snapshots"
            importlib.reload(settings)
            self.assertEqual(Path(settings.SNAPSHOTS_DIR), Path("/tmp/x-snapshots"))
        finally:
            os.environ.pop("DOCTREE_SNAPSHOTS_DIR", None)
            if old is not None:
                os.environ["DOCTREE_SNAPSHOTS_DIR"] = old
            importlib.reload(settings)


class TestSelfDocumentingNamingAndSymmetry(unittest.TestCase):
    def test_config_dir_has_only_yaml_files_and_pypa_src_layout(self):
        """루트 config/에는 순수 YAML만 있고, src/ 아래에는 doctree 패키지 하나만 존재한다(PyPA 표준 src-layout)."""
        # content_category_map.yaml은 개인 Drive 파일 ID가 담긴 로컬 전용(.gitignore) 파일이라 있을 수도 없을 수도 있다.
        config_files = sorted(
            p.name for p in (ROOT / "config").iterdir()
            if not p.name.startswith(".") and p.name != "content_category_map.yaml"
        )
        self.assertEqual(
            config_files,
            [
                "category_tree.yaml",
                "content_category_map.example.yaml",
                "local_corpus_map.yaml",
                "project_layout_profiles.yaml",
            ],
        )
        src_top = sorted(
            p.name for p in (ROOT / "src").iterdir()
            if not p.name.startswith(".") and not p.name.endswith(".egg-info") and p.name != "__pycache__"
        )
        self.assertEqual(src_top, ["doctree"])

    def test_src_doctree_and_tests_mirror_self_documenting_structure(self):
        """src/doctree/와 tests/는 동일한 하위 디렉터리 및 1:1 모듈 구조를 갖는다."""
        pkg_root = ROOT / "src" / "doctree"
        src_dirs = sorted(
            str(p.relative_to(pkg_root))
            for p in pkg_root.rglob("*")
            if p.is_dir() and p.name != "__pycache__" and (p / "__init__.py").is_file()
        )
        test_dirs = sorted(
            str(p.relative_to(ROOT / "tests"))
            for p in (ROOT / "tests").rglob("*")
            if p.is_dir() and p.name != "__pycache__"
        )
        self.assertEqual(
            src_dirs,
            [
                "content_taxonomy",
                "doctree_cli",
                "drive_sync",
                "pdf_threat_audit",
                "pipeline",
                "reference_hub",
                "runtime_env",
            ],
        )
        self.assertEqual(src_dirs, test_dirs)

        src_modules = sorted(
            str(p.relative_to(pkg_root))
            for p in pkg_root.rglob("*.py")
            if p.name != "__init__.py"
        )
        expected_tests = sorted(
            str(Path(rel).parent / f"test_{Path(rel).name}") for rel in src_modules
        )
        actual_tests = sorted(
            str(p.relative_to(ROOT / "tests"))
            for p in (ROOT / "tests").rglob("*.py")
            if p.name != "__init__.py"
        )
        self.assertEqual(actual_tests, expected_tests)

    def _assert_package_facade_completeness(self, pkg_root: Path) -> None:
        """모든 패키지 __init__.py _EXPORTS가 하위 모듈 __all__의 모든 공개 심볼을 누락 없이·소유권 일치하게 노출하는지 검증한다."""
        for subpkg_dir in sorted(p for p in pkg_root.iterdir() if p.is_dir() and (p / "__init__.py").is_file()):
            pkg_name = f"doctree.{subpkg_dir.name}"
            pkg_mod = importlib.import_module(pkg_name)
            exports = getattr(pkg_mod, "_EXPORTS", None)
            self.assertIsNotNone(exports, f"{pkg_name} must define _EXPORTS")

            for sym, target_submod in exports.items():
                sub_mod = importlib.import_module(f"{pkg_name}.{target_submod}")
                sub_all = set(getattr(sub_mod, "__all__", ()))
                self.assertIn(
                    sym,
                    sub_all,
                    f"{pkg_name}._EXPORTS[{sym!r}] -> {target_submod} is absent from {target_submod}.__all__",
                )

            for py_file in sorted(subpkg_dir.glob("*.py")):
                if py_file.name == "__init__.py":
                    continue
                sub_mod = importlib.import_module(f"{pkg_name}.{py_file.stem}")
                sub_all = set(getattr(sub_mod, "__all__", ()))
                if py_file.stem == "command_dispatcher":
                    external_reexports = {
                        key for key, target in getattr(sub_mod, "_LAZY_EXPORTS", {}).items()
                        if not target.startswith(f"{pkg_name}.")
                    }
                    sub_all -= external_reexports
                missing = sorted(sub_all - set(exports))
                self.assertEqual(
                    missing,
                    [],
                    f"{pkg_name}.__init__._EXPORTS omits {py_file.stem}.__all__ symbols: {missing}",
                )

    def _assert_single_module_exports(self, name: str) -> None:
        mod = importlib.import_module(name)
        if name == "doctree" or name.count(".") in (1, 2):
            self.assertTrue(hasattr(mod, "__all__"), f"{name} must define __all__")
        for exported in getattr(mod, "__all__", ()):
            self.assertTrue(hasattr(mod, exported), f"{name}.{exported}")
            if exported != "__version__":
                self.assertFalse(exported.startswith("_"), f"{name}.{exported} must be public")
        if name.count(".") == 1:
            self.assertTrue(set(mod.__all__).issubset(set(dir(mod))))
            with self.assertRaises(AttributeError):
                _ = mod.non_existent_symbol_xyz

    def test_all_modules_and_facades_importable(self):
        """모든 도메인 모듈(boundary_errors 포함 동적 전수 탐색)과 패키지 Facade(__all__)가 완전하게 import된다."""
        pkg_root = ROOT / "src" / "doctree"
        module_names = ["doctree"]
        for py_file in sorted(pkg_root.rglob("*.py")):
            rel = py_file.relative_to(ROOT / "src").with_suffix("")
            mod_name = ".".join(rel.parts).removesuffix(".__init__")
            if mod_name not in module_names:
                module_names.append(mod_name)

        self.assertIn("doctree.runtime_env.boundary_errors", module_names)
        for name in module_names:
            self._assert_single_module_exports(name)
        self._assert_package_facade_completeness(pkg_root)

    def _assert_import_node_respects_boundaries(
        self,
        py_file: Path,
        layer: str,
        node: ast.ImportFrom,
    ) -> None:
        if not node.module or not node.module.startswith("doctree"):
            return
        target_parts = node.module.split(".")
        target_layer = target_parts[1] if len(target_parts) > 1 else "root"

        if layer == "runtime_env":
            self.assertEqual(
                target_layer,
                "runtime_env",
                f"runtime_env 모듈({py_file.name})이 상위 계층({node.module})을 참조함",
            )
        if layer in {"drive_sync", "content_taxonomy", "pdf_threat_audit", "pipeline", "reference_hub"}:
            self.assertIn(
                target_layer,
                {layer, "runtime_env"},
                f"도메인 모듈({layer}/{py_file.name})이 허용되지 않은 계층({node.module})을 참조함",
            )

        target_mod = importlib.import_module(node.module)
        target_all = set(getattr(target_mod, "__all__", ()))
        for alias in node.names:
            if alias.name != "__version__":
                self.assertFalse(
                    alias.name.startswith("_"),
                    f"{py_file.name}에서 비공개 심볼 {node.module}.{alias.name}를 import함",
                )
            self.assertIn(
                alias.name,
                target_all,
                f"{py_file.name}에서 __all__ 밖의 심볼 {node.module}.{alias.name}를 import함",
            )

    def test_module_encapsulation_and_layer_import_boundaries(self):
        """모든 모듈은 공개 심볼(__all__)만 외부에 노출·참조하며 계층 간 단방향 의존성, 무결합 및 모듈 전역 불변성을 지킨다."""
        kata_mod = importlib.import_module("doctree.content_taxonomy.practice_kata_builder")
        self.assertIsInstance(kata_mod.SUPPORTED_LANG_MAP, MappingProxyType)
        with self.assertRaises(TypeError):
            kata_mod.SUPPORTED_LANG_MAP["rb"] = "Ruby"  # type: ignore[index]

        pkg_root = ROOT / "src" / "doctree"
        for py_file in sorted(pkg_root.rglob("*.py")):
            rel_parts = py_file.relative_to(pkg_root).parts
            layer = rel_parts[0] if len(rel_parts) > 1 else "root"
            mod_name = ".".join(py_file.relative_to(ROOT / "src").with_suffix("").parts)
            mod = importlib.import_module(mod_name)
            for attr_name, attr_val in vars(mod).items():
                if not attr_name.startswith("__"):
                    self.assertNotIsInstance(
                        attr_val,
                        (list, dict, set),
                        f"{mod_name}.{attr_name} must use immutable container (tuple/MappingProxyType/frozenset)",
                    )

            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self._assert_import_node_respects_boundaries(py_file, layer, node)

    def _assert_markdown_local_links_exist(self, md_path: Path, text: str) -> None:
        re_mod = importlib.import_module("re")
        for match in re_mod.finditer(r"\]\(([^)#\s]+)(?:#L\d+(?:-L\d+)?)?\)", text):
            rel = match.group(1)
            if not rel.startswith(("http://", "https://")):
                self.assertTrue((md_path.parent / rel).resolve().exists(), f"{md_path.name} 깨진 로컬 링크: {rel}")

    def test_readme_documents_all_modules_subcommands_and_valid_links(self):
        """README.md와 docs/GUIDE.md는 모든 도메인·테스트 모듈, 19개 CLI 서브커맨드 및 유효한 로컬 상대 경로 링크를 정합하게 유지한다."""
        dispatcher_mod = importlib.import_module("doctree.doctree_cli.command_dispatcher")

        readme_path = ROOT / "README.md"
        guide_path = ROOT / "docs" / "GUIDE.md"
        readme_text = readme_path.read_text(encoding="utf-8")
        guide_text = guide_path.read_text(encoding="utf-8")
        self.assertIn("docs/GUIDE.md", readme_text)
        combined_text = f"{readme_text}\n{guide_text}"
        self.assertNotIn("handcrafted/research/toolchain", combined_text)
        self.assertNotIn("`handcrafted`, `research`, `toolchain`", combined_text)

        for py_file in sorted((ROOT / "src" / "doctree").rglob("*.py")):
            if py_file.name != "__init__.py":
                self.assertIn(py_file.name, combined_text, f"문서 누락 모듈: {py_file.name}")
        for test_file in sorted((ROOT / "tests").rglob("test_*.py")):
            self.assertIn(test_file.name, combined_text, f"문서 누락 테스트 파일: {test_file.name}")

        topic_map = dispatcher_mod.build_parser().parse_args(["help"]).topic_parsers
        subcmds = sorted(k[0] for k in topic_map if len(k) == 1)
        self.assertEqual(len(subcmds), 19)
        for subcmd in subcmds:
            self.assertIn(f"doctree {subcmd}", combined_text, f"문서 CLI 레퍼런스 누락 명령: {subcmd}")

        self._assert_markdown_local_links_exist(readme_path, readme_text)
        self._assert_markdown_local_links_exist(guide_path, guide_text)

    def _extract_module_deps_and_check_tmp_literals(self, py_file: Path, mod_name: str) -> set[str]:
        forbidden_tmp_literals = (".current.tmp", ".move_tmp", ".nfc_dir_tmp")
        deps: set[str] = set()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("doctree") and node.module != mod_name:
                deps.add(node.module)
            elif isinstance(node, ast.Import):
                deps.update(a.name for a in node.names if a.name.startswith("doctree") and a.name != mod_name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for bad_lit in forbidden_tmp_literals:
                    self.assertNotIn(bad_lit, node.value, f"{py_file.name}:{node.lineno} static temp {bad_lit!r}")
        return deps

    def _assert_acyclic_import_graph(self, graph: dict[str, set[str]]) -> None:
        visiting: set[str] = set()
        visited: set[str] = set()

        def _dfs(node_name: str, trail: list[str]) -> None:
            visiting.add(node_name)
            for dep in sorted(graph.get(node_name, ())):
                if dep in visiting:
                    self.fail(f"Circular import detected: {' -> '.join([*trail, dep])}")
                if dep not in visited and dep in graph:
                    _dfs(dep, [*trail, dep])
            visiting.remove(node_name)
            visited.add(node_name)

        for mod_name in sorted(graph):
            if mod_name not in visited:
                _dfs(mod_name, [mod_name])

    def _assert_cli_handler_coupling_and_arch_fitness(self, pkg_root: Path, graph: dict[str, set[str]]) -> None:
        import sys

        cli_handlers = {
            f"doctree.doctree_cli.{p.stem}"
            for p in (pkg_root / "doctree_cli").glob("*_cli_handlers.py")
        }
        for handler_mod in sorted(cli_handlers):
            true_deps = graph[handler_mod] - {"doctree.doctree_cli"}
            self.assertEqual(
                sorted(true_deps & cli_handlers),
                [],
                f"Horizontal sibling CLI handler import in {handler_mod}: {sorted(true_deps & cli_handlers)}",
            )
            self.assertLessEqual(
                len(true_deps),
                12,
                f"CLI handler {handler_mod} TRUE Ce={len(true_deps)} > 12: {sorted(true_deps)}",
            )
        arch_fitness = ROOT.parents[1] / "dev-tools" / "engineering-baselines" / "arch-fitness.py"
        if arch_fitness.is_file():
            fitness_args = [
                sys.executable,
                "-B",
                str(arch_fitness),
                "--repo-root",
                str(ROOT),
                "--target-python",
                "3.11",
                "--strict",
            ]
            baseline_file = ROOT / ".quality-gates-baseline.json"
            if baseline_file.is_file():
                fitness_args.extend(["--baseline", str(baseline_file)])
            fitness_args.append(str(pkg_root))
            proc = subprocess.run(fitness_args, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_architectural_fitness_zero_cycles_guarded_cli_no_static_tmp_and_ssot_tracks(self):
        """[Fitness Function] 암묵적 부모 패키지 간선 포함 순환 0건, CLI 핸들러 Ce<=12·무수평결합, 정적 .tmp 금지, CLI 가드, 트랙 SSOT 정합성을 검증한다."""
        dispatcher = importlib.import_module("doctree.doctree_cli.command_dispatcher")
        oss_handlers = importlib.import_module("doctree.doctree_cli.oss_cli_handlers")
        classifier = importlib.import_module("doctree.content_taxonomy.category_classifier")
        auditor = importlib.import_module("doctree.drive_sync.workspace_tree_auditor")

        pkg_root = ROOT / "src" / "doctree"
        graph: dict[str, set[str]] = {}
        for py_file in sorted(pkg_root.rglob("*.py")):
            mod_name = ".".join(py_file.relative_to(ROOT / "src").with_suffix("").parts).removesuffix(".__init__")
            deps = self._extract_module_deps_and_check_tmp_literals(py_file, mod_name)
            if "." in mod_name:
                deps.add(mod_name.rsplit(".", 1)[0])
            graph[mod_name] = deps
        self._assert_acyclic_import_graph(graph)
        self._assert_cli_handler_coupling_and_arch_fitness(pkg_root, graph)

        for mod, prefix in ((dispatcher, "cmd_"), (oss_handlers, "cmd_oss_"), (oss_handlers, "handle_oss_")):
            for attr in sorted(dir(mod)):
                if attr.startswith(prefix):
                    self.assertTrue(getattr(getattr(mod, attr), "is_boundary_guarded", False), f"{mod.__name__}.{attr}")

        catalog = classifier.load_catalog(
            ROOT / "config" / "category_tree.yaml",
            ROOT / "config" / "content_category_map.example.yaml",
        )
        sub_ids = {sub.id for cat in catalog.categories for sub in cat.subcategories}
        self.assertEqual(sub_ids, set(auditor.SUBCATEGORY_TO_TRACK.keys()))
        self.assertTrue(set(auditor.SUBCATEGORY_TO_TRACK.values()).issubset(set(auditor.ALL_HANDCRAFTED_TRACKS)))

    def _assert_concurrent_atomic_write(self, base: Path) -> None:
        futures_mod = importlib.import_module("concurrent.futures")
        target = base / "shared.bin"
        payloads = [bytes([idx]) * 4096 for idx in range(1, 9)]
        settings.atomic_write_bytes(target, payloads[0])
        valid_set = set(payloads)

        def _writer(data: bytes) -> None:
            for _ in range(10):
                settings.atomic_write_bytes(target, data)

        def _reader(_: int) -> None:
            for _ in range(30):
                self.assertIn(target.read_bytes(), valid_set)

        with futures_mod.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_writer, p) for p in payloads[:4]]
            futs.extend(pool.submit(_reader, i) for i in range(4))
            for fut in futs:
                fut.result()
        self.assertEqual(list(base.glob(".*shared.bin*")), [])

    def _assert_locked_dir_raises_permission_error(self, base: Path) -> None:
        if os.geteuid() == 0:
            return
        errors_mod = importlib.import_module("doctree.runtime_env.boundary_errors")
        locked = base / "locked_dir"
        locked.mkdir()
        (locked / "a.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
        locked.chmod(0o000)
        try:
            with self.assertRaises(errors_mod.SnapshotStorageError) as exc_ctx:
                settings.discover_local_pdfs([locked])
            self.assertIsInstance(exc_ctx.exception.__cause__, PermissionError)
        finally:
            locked.chmod(0o755)

    def test_concurrency_cc1_atomic_write_and_fault_fi2_fi5_discover_pdfs(self):
        """[Concurrency CC-1 + Fault FI-2/FI-5] atomic_write_bytes 다중 동시 쓰기/읽기 무결성 및 권한거부·순환심링크 탐지를 검증한다."""
        tempfile_mod = importlib.import_module("tempfile")
        with tempfile_mod.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._assert_concurrent_atomic_write(base)
            self._assert_locked_dir_raises_permission_error(base)
            cyc_root = base / "cyc"
            cyc_root.mkdir()
            (cyc_root / "ok.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (cyc_root / "loop.pdf").symlink_to(cyc_root / "loop.pdf")
            with self.assertRaises(OSError):
                settings.discover_local_pdfs([cyc_root])


class TestSnapshotsIgnoredAndNoLedger(unittest.TestCase):
    def test_no_ledger_directory(self):
        """ledger/ 디렉터리는 존재하지 않고 snapshots/만 사용한다."""
        self.assertFalse((ROOT / "ledger").exists())

    def test_gitignore_has_snapshots(self):
        """.gitignore에 snapshots/가 있다."""
        lines = [line.strip() for line in (ROOT / ".gitignore").read_text().splitlines()]
        self.assertIn("snapshots/", lines)

    def test_snapshots_outputs_ignored_by_git(self):
        """스냅샷 산출물(snapshots/*)은 git이 무시해 커밋되지 않는다."""
        result = subprocess.run(
            ["git", "check-ignore", "-q", "snapshots/2026-10-27.json"],
            cwd=ROOT,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


@hypothesis.settings(max_examples=80, deadline=None)
@hypothesis.given(
    raw_val=hypothesis.strategies.one_of(
        hypothesis.strategies.none(),
        hypothesis.strategies.booleans(),
        hypothesis.strategies.integers(),
        hypothesis.strategies.text(max_size=60),
    ),
    folder=hypothesis.strategies.text(max_size=40),
    name=hypothesis.strategies.text(max_size=40),
    page_num=hypothesis.strategies.integers(min_value=1, max_value=5000),
)
@hypothesis.example(raw_val=None, folder="", name="", page_num=1)
@hypothesis.example(
    raw_val="A|{B}<C>\"'\\\n\r\t\x00\u200b```",
    folder="/   /  /",
    name="  한글.pdf  ",
    page_num=1,
)
@hypothesis.example(raw_val=False, folder="CS/DB", name="튜닝.pdf", page_num=12)
def test_property_fuzz_workspace_settings_string_and_path_helpers(
    raw_val: object,
    folder: str,
    name: str,
    page_num: int,
) -> None:
    """normalize_nfc, sanitize_dot_label, format_record_path, build_default_toc_entry의 멱등성·구분자 제거·경로 정규화 불변식을 검증한다."""
    nfc = normalize_nfc(raw_val)
    assert normalize_nfc(nfc) == nfc
    assert unicodedata.is_normalized("NFC", nfc)

    label = sanitize_dot_label(str(raw_val or ""))
    assert sanitize_dot_label(label) == label
    assert all(ch not in label for ch in ("|", "{", "}", "<", ">", '"', "\\", "\n", "\r", "\t"))
    assert "```" not in label
    assert all(ch.isprintable() for ch in label)

    rec_path = format_record_path({"folder_path": folder, "name": name})
    assert unicodedata.is_normalized("NFC", rec_path)
    assert not rec_path.startswith("/")

    toc = build_default_toc_entry(nfc, page_num, chapter_title="", section_title="   ")
    assert toc["page"] == page_num
    assert toc["chapter"] == DEFAULT_TOC_CHAPTER
    assert toc["section"] == f"{page_num:02d}_페이지_핵심"


if __name__ == "__main__":
    unittest.main()
