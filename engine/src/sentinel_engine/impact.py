"""Bounded reverse relationships over workspace-local Python imports."""

import ast
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable

from .semantic import Analyzer, BudgetReached, Module, dotted

FILE_LIMIT = 48
EDGE_LIMIT = 30
DEPTH_LIMIT = 3
CALLER_LIMIT = 4
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
          ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _module_imports(model: Analyzer, module: Module):
    bindings = defaultdict(list)
    uncertain = False
    for node in module.tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            model.tick()
            if alias.name == "*":
                uncertain = True
                continue
            if isinstance(node, ast.Import):
                prefix, level = alias.name, 0
                binding = alias.asname or prefix.split(".")[0]
                qualification = prefix if not alias.asname else binding
                paths = model.local_module_paths(module, prefix, level)
            else:
                base, level = node.module or "", node.level
                binding = qualification = alias.asname or alias.name
                parent = model.local_module_paths(module, base, level)
                child = model.local_module_paths(module, ".".join(filter(None, (base, alias.name))), level)
                if parent and child:
                    # The initializer can bind the name without importing
                    # the submodule. Report only the explicit parent import.
                    uncertain = True
                    if len(parent) == 1:
                        bindings[binding].append((parent[0], node.lineno, ""))
                    continue
                paths = parent or child
            if len(paths) > 1:
                uncertain = True
            bindings[binding].append((paths[0] if len(paths) == 1 else None, node.lineno, qualification))
    return bindings, uncertain


def _function_calls(model: Analyzer, module: Module, bindings):
    callers = defaultdict(list)
    limited = False
    for function in module.tree.body:
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        nodes = []
        for statement in function.body:
            for node in ast.walk(statement):
                model.tick()
                nodes.append(node)
        # A nested scope or a local import needs a more precise binding model.
        if any(isinstance(node, (*SCOPES, ast.Import, ast.ImportFrom, ast.Match, ast.ExceptHandler)) for node in nodes):
            limited = True
            continue
        local = {node.arg for node in ast.walk(function.args) if isinstance(node, ast.arg)}
        local.update(node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)))
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            name = dotted(node.func)
            head = name.split(".")[0]
            candidates = bindings.get(head, ())
            if head in local or head in module.rebound or len(candidates) != 1:
                continue
            target, line, qualification = candidates[0]
            if target is None or not qualification or (name != qualification and not name.startswith(qualification + ".")):
                continue
            sites = callers[target, line]
            site = {"function": function.name, "line": node.lineno}
            if len(function.name) > 96 or (len(sites) >= CALLER_LIMIT and site not in sites):
                limited = True
            elif site not in sites:
                sites.append(site)
    return callers, limited


def inspect_change(workspace: str, target: str, candidates: list[str], truncated: bool,
                   cancelled: Callable[[], bool]) -> dict:
    model = Analyzer(workspace, cancelled, module_limit=FILE_LIMIT)
    reverse = defaultdict(list)
    inspected = 0
    skipped = 0
    limited = truncated
    selected = model.root.joinpath(target)
    try:
        for candidate in candidates:
            module = model.load(model.root.joinpath(candidate))
            if module is None:
                skipped += 1
                continue
            bindings, ambiguous = _module_imports(model, module)
            callers, incomplete_calls = _function_calls(model, module, bindings)
            limited |= ambiguous or incomplete_calls
            inspected += 1
            edges = {(path, line) for entries in bindings.values() for path, line, _ in entries if path is not None}
            for dependency, line in sorted(edges):
                if dependency != module.path:
                    reverse[dependency].append((module, line, callers.get((dependency, line), [])))
    except BudgetReached:
        limited = True

    relationships = []
    seen = {selected}
    queue = deque([(selected, 0)])
    while queue:
        dependency, depth = queue.popleft()
        if depth >= DEPTH_LIMIT:
            limited |= bool(reverse[dependency])
            continue
        for module, line, callers in reverse[dependency]:
            if cancelled() or len(relationships) >= EDGE_LIMIT:
                limited = True
                queue.clear()
                break
            if module.path == selected:
                continue
            relationships.append({"path": module.relative, "line": line,
                                  "imports": dependency.relative_to(model.root).as_posix(),
                                  "hops": depth + 1, "callers": callers})
            if module.path not in seen:
                seen.add(module.path)
                queue.append((module.path, depth + 1))
    return {"path": target, "relationships": relationships, "filesInspected": inspected,
            "filesSkipped": skipped, "limited": limited or skipped > 0}
