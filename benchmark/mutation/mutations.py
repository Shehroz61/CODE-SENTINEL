"""Deterministic source-level mutations for the Mutation Lab.

The mutations operate on Python's abstract syntax tree, never on raw text, and
re-render with ``ast.unparse``.  That keeps every variant parseable and keeps the
output stable across runs and machines.  A mutation returns ``None`` when it does
not apply to the given sources; the generator then records only the mutations
that actually changed the program.

Security behaviour is preserved by every mutation in ``PROFILES`` except the four
security transforms (``parameterize``, ``deshellify``, ``unparameterize``,
``shellify``).  Those are listed in ``SECURITY_MUTATIONS`` and are always labelled
``securityBehavior: "changed"`` by the generator.
"""

from __future__ import annotations

import ast
import re

Sources = dict[str, str]

PREFIX = "__cs_"

SECURITY_MUTATIONS = frozenset(
    {"parameterize", "deshellify", "unparameterize", "shellify"}
)
EXECUTE_ATTRS = frozenset({"execute", "executemany", "executescript"})
SUBPROCESS_CALLS = frozenset(
    {"subprocess.run", "subprocess.call", "subprocess.Popen",
     "subprocess.check_call", "subprocess.check_output"}
)


def _trees(sources: Sources) -> dict[str, ast.Module]:
    return {name: ast.parse(source) for name, source in sources.items()}


def _render(trees: dict[str, ast.Module]) -> Sources:
    rendered = {}
    for name, tree in trees.items():
        ast.fix_missing_locations(tree)
        rendered[name] = ast.unparse(tree) + "\n"
    return rendered


def _functions(tree: ast.Module) -> list[ast.FunctionDef]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def _single_name_target(node: ast.stmt) -> str | None:
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
        if isinstance(target, ast.Name):
            return target.id
    return None


def _loads(name: str, statements: list[ast.stmt]) -> bool:
    return any(
        isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
        for statement in statements
        for node in ast.walk(statement)
    )


def _stores(name: str, statements: list[ast.stmt]) -> bool:
    return any(
        isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Store)
        for statement in statements
        for node in ast.walk(statement)
    )


class _Rename(ast.NodeTransformer):
    def __init__(self, mapping: dict[str, str]) -> None:
        self.mapping = mapping

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id in self.mapping:
            node.id = self.mapping[node.id]
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:
        if node.arg in self.mapping:
            node.arg = self.mapping[node.arg]
        return node

    def visit_keyword(self, node: ast.keyword) -> ast.AST:
        if node.arg is not None and node.arg in self.mapping:
            node.arg = self.mapping[node.arg]
        self.generic_visit(node)
        return node

    def visit_alias(self, node: ast.alias) -> ast.AST:
        if node.asname is not None:
            if node.asname in self.mapping:
                node.asname = self.mapping[node.asname]
        elif node.name in self.mapping:
            node.name = self.mapping[node.name]
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if node.name in self.mapping:
            node.name = self.mapping[node.name]
        self.generic_visit(node)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef


def rename(sources: Sources) -> Sources | None:
    """Rename every locally defined function, parameter and stored name."""
    trees = _trees(sources)
    names: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(node.name)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)
    names = {name for name in names if name.isidentifier() and not name.startswith(PREFIX)}
    mapping = {}
    for name in sorted(names):
        candidate = f"m_{name}"
        suffix = 0
        while candidate in names:
            suffix += 1
            candidate = f"m_{suffix}_{name}"
        mapping[name] = candidate
    if not mapping:
        return None
    for tree in trees.values():
        _Rename(mapping).visit(tree)
    return _render(trees)


def _bodies(tree: ast.Module) -> list[list[ast.stmt]]:
    bodies = [tree.body]
    bodies.extend(function.body for function in _functions(tree))
    return bodies


def chain(sources: Sources) -> Sources | None:
    """Split one assignment per body into a temporary and a copy."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for body in _bodies(tree):
            for index, node in enumerate(list(body)):
                target = _single_name_target(node)
                if target is None or isinstance(node.value, ast.Constant):  # type: ignore[union-attr]
                    continue
                temporary = ast.Name(id=f"{PREFIX}tmp", ctx=ast.Store())
                body[index:index + 1] = [
                    ast.Assign(targets=[temporary], value=node.value),  # type: ignore[union-attr]
                    ast.Assign(
                        targets=[ast.Name(id=target, ctx=ast.Store())],
                        value=ast.Name(id=temporary.id, ctx=ast.Load()),
                    ),
                ]
                changed = True
                break
    return _render(trees) if changed else None


class _LoadRename(ast.NodeTransformer):
    def __init__(self, old: str, new: str) -> None:
        self.old = old
        self.new = new

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id == self.old and isinstance(node.ctx, ast.Load):
            node.id = self.new
        return node


def alias(sources: Sources) -> Sources | None:
    """Add an alias assignment and read the later uses through it."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for body in _bodies(tree):
            for index, node in enumerate(list(body)):
                target = _single_name_target(node)
                if target is None or target.startswith(PREFIX):
                    continue
                tail = body[index + 1:]
                if not _loads(target, tail) or _stores(target, tail):
                    continue
                alias_name = f"{PREFIX}alias_{target}"
                body.insert(
                    index + 1,
                    ast.Assign(
                        targets=[ast.Name(id=alias_name, ctx=ast.Store())],
                        value=ast.Name(id=target, ctx=ast.Load()),
                    ),
                )
                for statement in body[index + 2:]:
                    _LoadRename(target, alias_name).visit(statement)
                changed = True
                break
    return _render(trees) if changed else None


def _format_string(node: ast.JoinedStr) -> ast.Call | None:
    parts: list[str] = []
    arguments: list[ast.expr] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            parts.append(value.value.replace("{", "{{").replace("}", "}}"))
        elif isinstance(value, ast.FormattedValue):
            if value.format_spec is not None or value.conversion not in (-1, None):
                return None
            parts.append("{" + str(len(arguments)) + "}")
            arguments.append(value.value)
        else:
            return None
    call = ast.Call(
        func=ast.Attribute(value=ast.Constant(value="".join(parts)), attr="format", ctx=ast.Load()),
        args=arguments,
        keywords=[],
    )
    return ast.copy_location(call, node)


class _StringStyle(ast.NodeTransformer):
    def visit_JoinedStr(self, node: ast.JoinedStr) -> ast.AST:
        replacement = _format_string(node)
        return replacement if replacement is not None else node


def string_style(sources: Sources) -> Sources | None:
    """Express f-strings with ``str.format`` instead of interpolation."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr) and _format_string(node) is not None:
                changed = True
                break
        if changed:
            _StringStyle().visit(tree)
    return _render(trees) if changed else None


def indirection(sources: Sources) -> Sources | None:
    """Route one computed value through a pass-through helper function."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        used = False
        for function in _functions(tree):
            wrapped = False
            for node in function.body:
                target = _single_name_target(node)
                if target is None or isinstance(node.value, ast.Constant):  # type: ignore[union-attr]
                    continue
                call = node.value  # type: ignore[union-attr]
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == f"{PREFIX}identity":
                    continue
                node.value = ast.Call(  # type: ignore[union-attr]
                    func=ast.Name(id=f"{PREFIX}identity", ctx=ast.Load()),
                    args=[call],
                    keywords=[],
                )
                wrapped = used = changed = True
                break
            if wrapped:
                continue
            for node in ast.walk(function):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                if isinstance(node.func, ast.Name) and node.func.id == f"{PREFIX}identity":
                    continue
                argument = node.args[0]
                if isinstance(argument, ast.Constant):
                    continue
                if isinstance(argument, ast.Call) and isinstance(argument.func, ast.Name) and argument.func.id == f"{PREFIX}identity":
                    continue
                node.args[0] = ast.Call(
                    func=ast.Name(id=f"{PREFIX}identity", ctx=ast.Load()),
                    args=[argument],
                    keywords=[],
                )
                used = changed = True
                break
        if used and not any(
            isinstance(node, ast.FunctionDef) and node.name == f"{PREFIX}identity"
            for node in tree.body
        ):
            helper = ast.parse(
                f"def {PREFIX}identity(value):\n    return value\n"
            ).body[0]
            tree.body.insert(0, helper)
    return _render(trees) if changed else None


def conditional(sources: Sources) -> Sources | None:
    """Wrap trailing statements (or a whole body) in ``if True:``."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for function in _functions(tree):
            wrapped = False
            for index, node in enumerate(function.body):
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    tail = function.body[index + 1:]
                    if not tail:
                        break
                    function.body[index + 1:] = [
                        ast.If(test=ast.Constant(value=True), body=tail, orelse=[])
                    ]
                    wrapped = changed = True
                    break
            if wrapped or not function.body:
                continue
            function.body[:] = [
                ast.If(test=ast.Constant(value=True), body=list(function.body), orelse=[])
            ]
            changed = True
    return _render(trees) if changed else None


# -- security-changing transforms ------------------------------------------


def _query_parts(node: ast.expr) -> tuple[str, list[ast.expr]] | None:
    """Split a dynamically built query into constant text and expressions."""
    if isinstance(node, ast.JoinedStr):
        text: list[str] = []
        values: list[ast.expr] = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                text.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                text.append("?")
                values.append(part.value)
            else:
                return None
        return "".join(text), values
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _query_parts(node.left)
        right = _query_parts(node.right)
        if left is None or right is None:
            return None
        return left[0] + right[0], left[1] + right[1]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            text = node.left.value
            if text.count("%s") != 1:
                return None
            return text.replace("%s", "?"), [node.right]
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, []
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        template = node.func.value.value
        for token in ("'{}'", '"{}"', "'{0}'", '"{0}"', "{}", "{0}"):
            if token in template:
                template = template.replace(token, "?")
                break
        else:
            return None
        return template, list(node.args)
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
        return "?", [node]
    return None


def _find_call(tree: ast.Module, predicate) -> ast.Call | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and predicate(node):
            return node
    return None


def parameterize(sources: Sources) -> Sources | None:
    """Replace a built SQL string and its inline input with bound parameters."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in EXECUTE_ATTRS
                and len(node.args) == 1
            ):
                continue
            parts = _query_parts(node.args[0])
            if parts is None or not parts[1]:
                continue
            text, values = parts
            if "?" not in text:
                continue
            node.args = [
                ast.Constant(value=text),
                ast.Tuple(elts=values, ctx=ast.Load()),
            ]
            changed = True
            break
    return _render(trees) if changed else None


def unparameterize(sources: Sources) -> Sources | None:
    """Inline the first bound parameter back into the SQL text."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in EXECUTE_ATTRS
                and len(node.args) == 2
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and "?" in node.args[0].value
            ):
                continue
            parameters = node.args[1]
            if isinstance(parameters, (ast.Tuple, ast.List)) and parameters.elts:
                value = parameters.elts[0]
            elif isinstance(parameters, ast.Dict) and parameters.values:
                value = parameters.values[0]
            else:
                continue
            head, _, tail = node.args[0].value.partition("?")
            combined: ast.expr = ast.Constant(value=head)
            for piece in (value, ast.Constant(value=tail)):
                combined = ast.BinOp(left=combined, op=ast.Add(), right=piece)
            node.args = [combined]
            changed = True
            break
    return _render(trees) if changed else None


def _command_parts(node: ast.expr) -> tuple[list[ast.expr], bool] | None:
    """Split a command string into shell words, keeping expressions separate."""
    if isinstance(node, ast.JoinedStr):
        words: list[ast.expr] = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                words.extend(ast.Constant(value=word) for word in part.value.split() if word)
            elif isinstance(part, ast.FormattedValue):
                words.append(part.value)
            else:
                return None
        return words, True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _command_parts(node.left)
        right = _command_parts(node.right)
        if left is None or right is None:
            return None
        return left[0] + right[0], True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        words = [ast.Constant(value=word) for word in node.value.split() if word]
        return words, bool(words)
    return None


def deshellify(sources: Sources) -> Sources | None:
    """Replace a shell command string with a fixed argument vector."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and _dotted(node.func) in SUBPROCESS_CALLS
                and node.args
                and not isinstance(node.args[0], (ast.List, ast.Tuple))
            ):
                continue
            shell = next((item for item in node.keywords if item.arg == "shell"), None)
            if shell is None or not (isinstance(shell.value, ast.Constant) and shell.value.value is True):
                continue
            parts = _command_parts(node.args[0])
            if parts is None or not parts[0] or not isinstance(parts[0][0], ast.Constant):
                continue
            node.args[0] = ast.List(elts=parts[0], ctx=ast.Load())
            for item in node.keywords:
                if item.arg == "shell":
                    item.value = ast.Constant(value=False)
            changed = True
            break
    return _render(trees) if changed else None


def shellify(sources: Sources) -> Sources | None:
    """Replace an argument vector with a shell string."""
    trees = _trees(sources)
    changed = False
    for tree in trees.values():
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and _dotted(node.func) in SUBPROCESS_CALLS
                and node.args
                and isinstance(node.args[0], (ast.List, ast.Tuple))
                and node.args[0].elts
            ):
                continue
            shell = next((item for item in node.keywords if item.arg == "shell"), None)
            if shell is not None and not (
                isinstance(shell.value, ast.Constant) and shell.value.value is False
            ):
                continue
            parts: list[ast.expr] = []
            for element in node.args[0].elts:
                if isinstance(element, ast.Constant) and isinstance(element.value, str):
                    parts.append(ast.Constant(value=element.value + " "))
                else:
                    parts.append(ast.FormattedValue(value=element, conversion=-1))
            if not parts:
                continue
            node.args[0] = ast.JoinedStr(values=parts)
            if shell is not None:
                shell.value = ast.Constant(value=True)
            else:
                node.keywords.append(ast.keyword(arg="shell", value=ast.Constant(value=True)))
            changed = True
            break
    return _render(trees) if changed else None


MUTATIONS = {
    "rename": rename,
    "chain": chain,
    "alias": alias,
    "string_style": string_style,
    "indirection": indirection,
    "conditional": conditional,
    "parameterize": parameterize,
    "unparameterize": unparameterize,
    "deshellify": deshellify,
    "shellify": shellify,
}


def apply_mutations(sources: Sources, names: list[str]) -> tuple[Sources, list[str]]:
    """Apply mutations in order, recording only the ones that changed source."""
    current = dict(sources)
    applied: list[str] = []
    for name in names:
        result = MUTATIONS[name](current)
        if result is None:
            continue
        applied.append(name)
        current = result
    return current, applied
