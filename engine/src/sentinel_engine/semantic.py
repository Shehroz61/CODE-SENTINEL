"""Bounded, syntax-only taint tracing for supported Python calls."""

from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from .findings import Finding

VERSION = "8"
MAX_MODULES = 16
MAX_BYTES = 128 * 1024
MAX_NODES = 6000
MAX_STEPS = 12000
MAX_DEPTH = 8
MAX_BRANCH_DEPTH = 6
MAX_TRACE = 20
MAX_FINDINGS = 100
EXCLUDED = {".git", ".sentinel", ".venv", "venv", ".verify", ".codex", ".freebuff", ".agents", ".aws", "build", "dist", "node_modules", "__pycache__"}
COMMAND_CALLS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}
FLASK_INPUT = {"flask.request.args", "flask.request.form", "flask.request.values", "flask.request.json"}
FLASK_GETTERS = {name + ".get" for name in FLASK_INPUT}
DJANGO_INPUT = {"GET", "POST", "COOKIES", "headers"}
FLOW_RULES = {
    22: ("PATH", "Untrusted input reaches a file path", "medium"),
    78: ("COMMAND", "Potential command injection", "high"),
    79: ("HTML", "Untrusted input marked safe for HTML", "medium"),
    89: ("SQL", "Potential SQL injection", "high"),
    94: ("CODE", "Untrusted input reaches Python evaluation", "high"),
    502: ("DESERIALIZATION", "Untrusted data reaches executable deserialization", "high"),
    601: ("REDIRECT", "Untrusted input controls a redirect", "medium"),
    918: ("HTTP", "Untrusted input controls a request URL", "medium"),
}
PATH_CALLS = {"open", "io.open", "os.open", "flask.send_file"}
DESERIALIZERS = {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads", "yaml.unsafe_load"}
HTTP_CALLS = {f"{module}.{method}" for module in ("requests", "httpx")
              for method in ("get", "post", "put", "patch", "delete", "head", "options")} | {"urllib.request.urlopen"}
HTTP_REQUEST_CALLS = {"requests.request", "httpx.request"}
YAML_OBJECT_LOADERS = {"yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader"}
YAML_DATA_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}
YAML_CALLS = {"yaml.load", "yaml.load_all"}
DATA_PARSERS = {"yaml.safe_load", "yaml.safe_load_all", "json.load", "json.loads", "ast.literal_eval"}
SINK_REFERENCES = DESERIALIZERS | YAML_CALLS | DATA_PARSERS | HTTP_CALLS | HTTP_REQUEST_CALLS | PATH_CALLS | COMMAND_CALLS | {
    "eval", "exec", "os.system", "os.popen", "pathlib.Path",
}
TEXT_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper"}
SQLITE_SINKS = {"execute", "executemany", "executescript"}
OPAQUE_BLOCKS = (ast.With, ast.For, ast.While, ast.Try, ast.TryStar)
NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


@dataclass(frozen=True)
class Step:
    path: str
    line: int
    kind: str


@dataclass(frozen=True)
class Value:
    trace: tuple[Step, ...] = ()
    kind: str = ""
    program: tuple[Step, ...] = ()
    text_items: int | None = None
    reference: str = ""
    fixed_choices: tuple[Value, ...] = ()


EMPTY = Value()


def sqlite_member(receiver: Value, attr: str) -> Value:
    if attr in SQLITE_SINKS and receiver.kind in {"sqlite-connection", "sqlite-cursor", "sqlite-annotated"}:
        return Value(kind="sqlite-sink-annotated" if receiver.kind == "sqlite-annotated" else "sqlite-sink")
    if attr == "cursor" and receiver.kind == "sqlite-connection":
        return Value(kind="sqlite-cursor-factory")
    return EMPTY


@dataclass
class Module:
    path: Path
    relative: str
    tree: ast.Module
    functions: dict[str, ast.FunctionDef | None]
    imports: dict[str, tuple[str, int]]
    rebound: set[str]


class BudgetReached(Exception):
    pass


def advance(trace: tuple[Step, ...], step: Step) -> tuple[Step, ...]:
    if not trace or trace[-1] == step:
        return trace
    if len(trace) >= MAX_TRACE:
        return (*trace[: MAX_TRACE - 1], step)
    return (*trace, step)


def first_trace(values: list[Value]) -> tuple[Step, ...]:
    return next((value.trace for value in values if value.trace), ())


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted(node.value)
        return parent + "." + node.attr if parent else ""
    return ""


class Analyzer:
    def __init__(self, workspace: str, cancelled: Callable[[], bool], *, module_limit: int = MAX_MODULES) -> None:
        self.root = Path(workspace).resolve()
        self.cancelled = cancelled
        self.module_limit = module_limit
        self.modules: dict[Path, Module | None] = {}
        self.stack: set[tuple[Path, str]] = set()
        self.steps = 0
        self.unresolved: set[tuple[str, int, str]] = set()
        self.flows: dict[tuple[str, int, int, int], tuple[Finding, tuple[Step, ...]]] = {}

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or self.cancelled():
            raise BudgetReached

    def note(self, module: Module, node: ast.AST, reason: str) -> None:
        self.unresolved.add((module.relative, getattr(node, "lineno", 1), reason))

    def load(self, path: Path) -> Module | None:
        self.tick()
        try:
            path = path.resolve()
            relative = path.relative_to(self.root)
        except (OSError, RuntimeError, ValueError):
            return None
        if any(part.lower() in EXCLUDED for part in relative.parts):
            return None
        if path in self.modules:
            return self.modules[path]
        if len(self.modules) >= self.module_limit:
            raise BudgetReached
        self.modules[path] = None
        try:
            if not path.is_file():
                return None
            with path.open("rb") as file:
                data = file.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return None
            encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
            tree = ast.parse(data.decode(encoding))
            for index, _ in enumerate(ast.walk(tree)):
                if index >= MAX_NODES:
                    return None
        except (OSError, SyntaxError, UnicodeError, LookupError, ValueError, RecursionError):
            return None

        functions = {}
        imports = {}
        rebound = set()
        opaque_star_import = False
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                # A repeated binding is ambiguous without execution order.
                functions[node.name] = node if node.name not in functions else None
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    binding = alias.asname or alias.name.split(".")[0]
                    imports[binding] = (alias.name if alias.asname else binding, 0)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        qualified = ".".join(part for part in (node.module, alias.name) if part)
                        imports[alias.asname or alias.name] = (qualified, node.level)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                rebound.update(target.id for target in targets if isinstance(target, ast.Name))
            elif isinstance(node, OPAQUE_BLOCKS):
                for child in ast.walk(node):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        rebound.add(child.id)
                    if isinstance(child, (ast.Import, ast.ImportFrom)):
                        rebound.update(alias.asname or alias.name.split(".")[0] for alias in child.names)
                        opaque_star_import |= any(alias.name == "*" for alias in child.names)
        if opaque_star_import:
            rebound.update(imports.keys() | functions.keys())
        rebound.update(functions.keys() & imports.keys())
        for name in rebound:
            functions.pop(name, None)
            imports.pop(name, None)
        module = Module(path, relative.as_posix(), tree, functions, imports, rebound)
        self.modules[path] = module
        return module

    def local_module_paths(self, module: Module, name: str, level: int) -> list[Path]:
        if not name:
            return []
        if level:
            parent = module.path.parent
            for _ in range(level - 1):
                parent = parent.parent
            bases = [parent]
        else:
            bases = list(dict.fromkeys((self.root, module.path.parent)))
        candidates = []
        for base in bases:
            if not base.is_relative_to(self.root):
                continue
            stem = base.joinpath(*name.split("."))
            for path in (stem.with_suffix(".py"), stem / "__init__.py"):
                try:
                    resolved = path.resolve()
                    if resolved.is_relative_to(self.root) and path.is_file():
                        candidates.append(resolved)
                except (OSError, RuntimeError, ValueError):
                    continue
        return candidates

    def local_module(self, module: Module, name: str, level: int) -> Module | None:
        candidates = self.local_module_paths(module, name, level)
        if len(candidates) != 1:
            return None
        return self.load(candidates[0])

    def reference(self, node: ast.AST, module: Module, env: dict[str, Value]) -> tuple[str, int]:
        name = dotted(node)
        head, dot, tail = name.partition(".")
        if head in env or head in module.rebound:
            return "", 0
        if head in module.imports:
            prefix, level = module.imports[head]
            return prefix + dot + tail, level
        # Only the supported builtin may be inferred from an unqualified name.
        return (name, 0) if "." not in name else ("", 0)

    def mark(self, value: Value, module: Module, node: ast.AST, kind: str) -> Value:
        step = Step(module.relative, node.lineno, kind)
        return replace(value, trace=advance(value.trace, step), program=advance(value.program, step))

    def known_reference(self, name: str, level: int, module: Module) -> Value:
        if level != 0 or name in module.functions:
            return EMPTY
        if name == "sqlite3.connect":
            return Value(kind="sqlite-factory")
        if name in SINK_REFERENCES | YAML_OBJECT_LOADERS | YAML_DATA_LOADERS:
            # Imported names with a local module of the same name do not prove a library call.
            owner, dot, _ = name.partition(".")
            if dot and self.local_module_paths(module, owner, 0):
                return EMPTY
            return Value(reference=name)
        return EMPTY

    def expression(self, node: ast.expr, module: Module, env: dict[str, Value]) -> Value:
        self.tick()
        if isinstance(node, ast.Constant):
            return Value(kind="text" if isinstance(node.value, str) else "literal")
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            return self.known_reference(*self.reference(node, module, env), module)
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [self.expression(item, module, env) for item in node.elts]
            return Value(first_trace(items), "argv", items[0].trace if items else (),
                         len(items) if all(item.kind == "text" for item in items) else None)
        if isinstance(node, ast.Dict):
            keys = [self.expression(key, module, env) for key in node.keys if key is not None]
            values = [self.expression(value, module, env) for value in node.values]
            fixed = all(isinstance(key, ast.Constant) for key in node.keys)
            return Value(first_trace([*keys, *values]), fixed_choices=tuple(values) if fixed else ())
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            subject = node.value if isinstance(node, ast.Subscript) else node
            name, level = self.reference(subject, module, env)
            if level == 0 and (name == "sys.argv" or name in FLASK_INPUT):
                return Value((Step(module.relative, node.lineno, "source"),))
            if (isinstance(subject, ast.Attribute) and subject.attr in DJANGO_INPUT
                    and isinstance(subject.value, ast.Name) and env.get(subject.value.id, EMPTY).kind == "django-request"):
                return Value((Step(module.relative, node.lineno, "source"),), "django-input")
            if isinstance(node, ast.Subscript):
                base = self.expression(node.value, module, env)
                index = self.expression(node.slice, module, env)
                if (base.fixed_choices and base.fixed_choices[0].kind in {"text", "literal", "path"}
                        and all(value.kind == base.fixed_choices[0].kind for value in base.fixed_choices)):
                    return Value(first_trace(list(base.fixed_choices)), base.fixed_choices[0].kind)
                return Value(base.trace or index.trace)
            receiver = self.expression(node.value, module, env)
            known = self.known_reference(name, level, module)
            if known != EMPTY:
                return known
            if node.attr in SQLITE_SINKS or node.attr == "cursor":
                return sqlite_member(receiver, node.attr)
            return Value(receiver.trace)
        if isinstance(node, ast.JoinedStr):
            values = [self.expression(value.value, module, env)
                      for value in node.values if isinstance(value, ast.FormattedValue)]
            return Value(first_trace(values), "text")
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            values = [self.expression(node.left, module, env), self.expression(node.right, module, env)]
            return Value(first_trace(values))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left = self.expression(node.left, module, env)
            right = self.expression(node.right, module, env)
            if left.kind == "path":
                return Value(left.trace or right.trace, "path")
        if isinstance(node, ast.Call):
            return self.call(node, module, env)
        self.note(module, node, "unsupported expression")
        return EMPTY

    def report(self, node: ast.Call, module: Module, cwe: int, trace: tuple[Step, ...], confidence: str = "medium") -> None:
        if not trace:
            return
        key = (module.relative, node.lineno, node.col_offset, cwe)
        if key in self.flows:
            return
        if len(self.flows) >= MAX_FINDINGS:
            raise BudgetReached
        family, title, severity = FLOW_RULES[cwe]
        finding = Finding(path=module.relative, ruleId=f"CS-{family}-TAINT", ruleName=title,
                          severity=severity, confidence=confidence, cwe=cwe,
                          message="The supported syntax model inferred a flow from external input to this operation.",
                          line=node.lineno, col=node.col_offset)
        self.flows[key] = (finding, advance(trace, Step(module.relative, node.lineno, "sink")))

    def call(self, node: ast.Call, module: Module, env: dict[str, Value]) -> Value:
        name, level = self.reference(node.func, module, env)
        sink_name = ""
        if isinstance(node.func, ast.Name) and (aliased := env.get(node.func.id, EMPTY).reference):
            sink_name = aliased
        elif name in SINK_REFERENCES:
            sink_name = self.known_reference(name, level, module).reference
        values = [self.expression(arg, module, env) for arg in node.args]
        keywords = {key.arg: self.expression(key.value, module, env) for key in node.keywords}
        trace = first_trace([*values, *keywords.values()])
        first = values[0] if values else EMPTY
        if level == 0 and (name == "input" and "input" not in module.functions or name in FLASK_GETTERS):
            return Value((Step(module.relative, node.lineno, "source"),), "text")
        if sink_name in {"os.system", "os.popen"}:
            self.report(node, module, 78, first.trace)
            return EMPTY
        if sink_name in PATH_CALLS | DESERIALIZERS | {"eval", "exec"}:
            weakness = 22 if sink_name in PATH_CALLS else 502 if sink_name in DESERIALIZERS else 94
            self.report(node, module, weakness, (first if values else keywords.get("file", EMPTY)).trace)
            return EMPTY
        if sink_name in YAML_CALLS:
            data = keywords.get("stream", first)
            loader = keywords.get("Loader", values[1] if len(values) > 1 else EMPTY).reference
            if loader in YAML_OBJECT_LOADERS:
                self.report(node, module, 502, data.trace)
            elif loader not in YAML_DATA_LOADERS and data.trace:
                self.note(module, node, "unresolved YAML loader")
            return Value(data.trace)
        if sink_name in DATA_PARSERS:
            if sink_name.startswith("json.") and any(key != "s" and key != "fp" for key in keywords) and trace:
                self.note(module, node, "unresolved JSON decoder options")
            return Value(trace)
        if sink_name in HTTP_CALLS | HTTP_REQUEST_CALLS:
            position = int(sink_name in HTTP_REQUEST_CALLS)
            positional = values[position] if len(values) > position else EMPTY
            self.report(node, module, 918, keywords.get("url", positional).trace)
            return EMPTY
        if sink_name == "pathlib.Path":
            return Value(trace, kind="path")
        if level == 0 and name in {"flask.redirect", "django.shortcuts.redirect", "markupsafe.Markup", "django.utils.safestring.mark_safe"}:
            self.report(node, module, 601 if name.endswith(".redirect") else 79, first.trace)
            return EMPTY
        if sink_name in COMMAND_CALLS:
            args = first if values else keywords.get("args", EMPTY)
            shell = next((item.value for item in node.keywords if item.arg == "shell"), None)
            executable = keywords.get("executable", EMPTY)
            if executable.trace:
                self.report(node, module, 78, executable.trace)
            elif isinstance(shell, ast.Constant) and shell.value is True:
                self.report(node, module, 78, args.trace)
            elif (shell is None or isinstance(shell, ast.Constant) and shell.value is False) and None not in keywords:
                if args.kind == "argv":
                    self.report(node, module, 78, args.program)
                elif args.trace:
                    self.note(module, node, "unknown command argument shape")
            elif trace:
                self.note(module, node, "unresolved shell setting")
            return EMPTY
        alias = env.get(node.func.id, EMPTY).kind if isinstance(node.func, ast.Name) else ""
        if (name, level) == ("sqlite3.connect", 0) or alias == "sqlite-factory":
            if len(values) <= 5 and "factory" not in keywords and None not in keywords and not any(
                isinstance(arg, ast.Starred) for arg in node.args
            ):
                return Value(kind="sqlite-connection")
            self.note(module, node, "unsupported SQLite connection factory")
            return EMPTY
        sqlite_callable = alias
        if isinstance(node.func, ast.Attribute):
            receiver = self.expression(node.func.value, module, env)
            attr = node.func.attr
            if receiver.kind == "path" and attr in {"open", "read_text", "read_bytes"}:
                self.report(node, module, 22, receiver.trace)
                return EMPTY
            if receiver.kind == "path" and attr in {"joinpath", "resolve", "absolute"}:
                return Value(receiver.trace or trace, "path")
            sqlite_callable = sqlite_member(receiver, attr).kind
            if attr in SQLITE_SINKS and not sqlite_callable and trace:
                self.note(module, node, "unresolved SQL receiver type")
            if attr == "format" and (receiver.kind == "text" or receiver.trace):
                return Value(receiver.trace or trace, "text")
            if attr == "join" and receiver.kind == "text":
                if (len(values) == 1 and not keywords and isinstance(node.args[0], (ast.List, ast.Tuple))
                        and first.text_items is not None):
                    separator = receiver.trace if first.text_items > 1 else ()
                    return Value(separator or first.trace, "text")
                self.note(module, node, "unsupported text join input")
                return EMPTY
            if receiver.kind == "text" and attr in TEXT_METHODS:
                return Value(receiver.trace or trace, "text")
            if (receiver.kind, attr) in {("text", "encode"), ("bytes", "decode")}:
                return Value(receiver.trace, "bytes" if attr == "encode" else "text")
            if receiver.kind == "django-input" and attr in {"get", "getlist"}:
                return Value(receiver.trace, "text")
            trace = trace or receiver.trace

        if sqlite_callable == "sqlite-cursor-factory":
            if not values and not keywords:
                return Value(kind="sqlite-cursor")
            self.note(module, node, "unsupported SQLite cursor factory")
            return EMPTY
        if sqlite_callable in {"sqlite-sink", "sqlite-sink-annotated"}:
            if not values or isinstance(node.args[0], ast.Starred) or None in keywords:
                self.note(module, node, "unsupported SQLite query arguments")
                return EMPTY
            # The first positional argument is SQL text. Later parameters are data.
            self.report(node, module, 89, first.trace, "low" if sqlite_callable.endswith("annotated") else "medium")
            return EMPTY

        owner = module
        function = module.functions.get(name) if "." not in name and not level else None
        if function is None and "." in name:
            prefix, _, leaf = name.rpartition(".")
            imported = self.local_module(module, prefix, level)
            if imported is not None:
                owner = imported
                function = owner.functions.get(leaf)
        if function is not None and not function.decorator_list and None not in keywords:
            return self.invoke(owner, function, module, node, values, keywords)
        if trace:
            self.note(module, node, "unresolved call with tainted input")
        return EMPTY

    def invoke(self, owner: Module, function: ast.FunctionDef, caller: Module, node: ast.Call,
               values: list[Value], keywords: dict) -> Value:
        signature = function.args
        parameters = [*signature.posonlyargs, *signature.args, *signature.kwonlyargs]
        positional = [*signature.posonlyargs, *signature.args]
        names = {parameter.arg for parameter in parameters}
        supplied = {parameter.arg for parameter in positional[:len(values)]}
        required = {parameter.arg for parameter in positional[:len(positional) - len(signature.defaults)]}
        required.update(parameter.arg for parameter, default in
                        zip(signature.kwonlyargs, signature.kw_defaults) if default is None)
        if (signature.vararg or signature.kwarg or len(values) > len(positional)
                or not keywords.keys() <= names or supplied & keywords.keys()
                or not required <= supplied | keywords.keys()
                or {item.arg for item in signature.posonlyargs} & keywords.keys()):
            self.note(caller, node, "unsupported argument binding")
            return EMPTY
        key = (owner.path, function.name)
        if key in self.stack or len(self.stack) >= MAX_DEPTH:
            self.note(caller, node, "call cycle or call depth limit")
            return EMPTY
        env = dict.fromkeys(names, EMPTY)
        env.update((parameter.arg, self.mark(value, caller, node, "argument"))
                   for parameter, value in zip(positional, values))
        env.update((name, self.mark(value, caller, node, "argument")) for name, value in keywords.items())
        self.stack.add(key)
        try:
            return self.mark(self.block(function.body, owner, env), caller, node, "call result")
        finally:
            self.stack.remove(key)

    def block(self, statements: list[ast.stmt], module: Module, env: dict[str, Value],
              branch_depth: int = 0) -> Value:
        for index, node in enumerate(statements):
            self.tick()
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if node.value is not None:
                    value = self.mark(self.expression(node.value, module, env), module, node, "assignment")
                    for target in targets:
                        if isinstance(target, ast.Name):
                            env[target.id] = value
                        else:
                            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                                original = env.get(target.value.id)
                                if original is not None and original.fixed_choices:
                                    for alias, bound in env.items():
                                        if bound.fixed_choices is original.fixed_choices:
                                            env[alias] = Value(bound.trace or value.trace)
                            self.note(module, node, "unsupported assignment target")
            elif isinstance(node, ast.AugAssign):
                # Text += text rebinds a name to immutable text. Other shapes
                # may mutate objects or call user code and are outside this model.
                target = node.target
                if isinstance(target, ast.Name):
                    left = env.get(target.id, EMPTY)
                    if isinstance(node.op, ast.Add) and left.kind == "text":
                        right = self.expression(node.value, module, env)
                        if right.kind == "text":
                            combined = Value(left.trace or right.trace, "text")
                            env[target.id] = self.mark(combined, module, node, "assignment")
                            continue
                    env[target.id] = EMPTY
                self.note(module, node, "unsupported augmented assignment")
            elif isinstance(node, ast.Expr):
                self.expression(node.value, module, env)
            elif isinstance(node, ast.Return):
                return self.mark(self.expression(node.value, module, env), module, node, "return") if node.value else EMPTY
            elif isinstance(node, OPAQUE_BLOCKS):
                self.note(module, node, "unsupported control flow")
                # SQLite's built-in Connection context manager yields that
                # same connection. Other context managers stay opaque.
                if isinstance(node, ast.With) and len(node.items) == 1 and branch_depth < MAX_BRANCH_DEPTH:
                    item = node.items[0]
                    receiver = self.expression(item.context_expr, module, env)
                    if isinstance(item.optional_vars, ast.Name) and receiver.kind == "sqlite-connection":
                        self.block(node.body, module, {**env, item.optional_vars.id: receiver}, branch_depth + 1)
                if not self.skip_opaque_block(node, env):
                    return EMPTY
            elif isinstance(node, ast.If):
                guard = node.test
                if not self.stack or branch_depth >= MAX_BRANCH_DEPTH:
                    self.note(module, node, "module-level conditional or branch depth limit")
                    return EMPTY
                if isinstance(guard, ast.Constant) and type(guard.value) is bool:
                    branch = node.body if guard.value else node.orelse
                    return self.block(branch + statements[index + 1:], module, env, branch_depth + 1)
                simple = isinstance(guard, ast.Name) or (
                    isinstance(guard, ast.UnaryOp) and isinstance(guard.op, ast.Not)
                    and isinstance(guard.operand, ast.Name)
                )
                if not simple:
                    self.note(module, node, "unsupported conditional guard")
                    return EMPTY
                # Follow each branch through the remaining statements. A return
                # on one path must not terminate or modify the other path.
                rest = statements[index + 1:]
                left = self.block(node.body + rest, module, env.copy(), branch_depth + 1)
                right = self.block(node.orelse + rest, module, env.copy(), branch_depth + 1)
                if left.kind != right.kind and (left.trace or right.trace):
                    self.note(module, node, "different return shapes across conditional paths")
                if left.program or right.program:
                    return Value(left.trace or right.trace, "argv", left.program or right.program)
                kind = left.kind if left.kind == right.kind else ""
                return Value(left.trace or right.trace, kind)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if node not in module.tree.body or any(alias.name == "*" for alias in node.names):
                    self.note(module, node, "unsupported import")
            elif isinstance(node, (ast.FunctionDef, ast.Pass)):
                if isinstance(node, ast.FunctionDef) and node not in module.tree.body:
                    self.note(module, node, "nested function")
            else:
                self.note(module, node, "unsupported control flow")
                return EMPTY
        return EMPTY

    def skip_opaque_block(self, block: ast.stmt, env: dict[str, Value]) -> bool:
        """Keep untouched immutable locals on the possible continuation path."""
        pending = [block]
        while pending:
            node = pending.pop()
            self.tick()
            if isinstance(node, (ast.Return, ast.Raise, ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom)):
                return False
            if isinstance(node, NESTED_SCOPES):
                return False
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                env[node.id] = EMPTY
            if isinstance(node, ast.ExceptHandler) and node.name:
                env[node.name] = EMPTY
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if any(alias.name == "*" for alias in node.names):
                    return False
                for alias in node.names:
                    env[alias.asname or alias.name.split(".")[0]] = EMPTY
            if isinstance(node, (ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
                name = node.rest if isinstance(node, ast.MatchMapping) else node.name
                if name:
                    env[name] = EMPTY
            pending.extend(ast.iter_child_nodes(node))
        for name, value in env.items():
            if value.kind not in {"text", "literal"}:
                env[name] = EMPTY
        return not isinstance(block, ast.While) or not isinstance(block.test, ast.Constant) or block.test.value is not True

    def run(self, path: str) -> tuple[list[Finding], list[dict], str, str | None]:
        limited = False
        try:
            module = self.load(Path(path))
            if module is None:
                return [], [], "partial", "The file could not be parsed within semantic analysis limits."
            self.block(module.tree.body, module, {})
            for function in module.functions.values():
                if function is None:
                    self.note(module, module.tree, "ambiguous function name")
                    continue
                if function.decorator_list:
                    self.note(module, function, "decorated function")
                # Inspect local bodies for internal sources even without callers.
                args = function.args
                params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
                env = {
                    argument.arg: Value(kind="sqlite-annotated")
                    if argument.annotation and self.reference(argument.annotation, module, {}) in {
                        ("sqlite3.Cursor", 0), ("sqlite3.Connection", 0)
                    } else Value(kind="django-request")
                    if argument.annotation and self.reference(argument.annotation, module, {}) == ("django.http.HttpRequest", 0)
                    else EMPTY
                    for argument in params
                }
                key = (module.path, function.name)
                self.stack.add(key)
                try:
                    self.block(function.body, module, env)
                finally:
                    self.stack.remove(key)
        except (BudgetReached, RecursionError):
            limited = True

        findings = []
        evidence = []
        for key in sorted(self.flows):
            finding, trace = self.flows[key]
            findings.append(finding)
            evidence.append({
                "path": finding.path, "ruleId": finding.ruleId, "line": finding.line, "col": finding.col,
                "trace": [{"path": step.path, "line": step.line, "kind": step.kind} for step in trace],
            })
        reasons = sorted({reason for _, _, reason in self.unresolved})
        if limited:
            reasons.append("analysis budget or cancellation")
        detail = "Unresolved paths: " + ", ".join(reasons) + "." if reasons else None
        return findings, evidence, "partial" if reasons else "complete", detail
