"""Zero-dependency intra-procedural lattice taint engine for Python ASTs.

This module classifies dangerous call sites with three confidence tiers:

* ``SAFE``: every command/payload operand is provably compile-time ``CLEAN``
  (literals, safe literal compositions, immutable module-level ``ALL_CAPS``
  literal constants, or ``pickle.dumps``/``marshal.dumps`` of ``CLEAN`` data),
  no ``**kwargs`` or ``*args`` unpacking obscures arguments, no non-literal
  ``shell=`` flag is passed, no ``subprocess`` environment/cwd/executable
  keyword is non-``CLEAN``, and no shell invocation or unsafe deserializer
  forces execution.
* ``REVIEW``: at least one operand (or ``shell=`` / ``**kwargs`` /
  ``executable`` / ``env`` / ``cwd``) is ``UNKNOWN`` and no operand is known
  ``TAINTED`` or forced-risky.
* ``CONFIRMED_RISK``: at least one operand flows from an untrusted ``TAINTED``
  source (``sys.argv``, ``os.environ``, ``input()``, ``socket.recv*``, network
  clients, ``open()``/``Path.open()``/``gzip.open()``/``bz2.open()``/
  ``lzma.open()``/``os.fdopen()``/``os.read()``/``read*()``, ``sys.stdin``,
  decoders on non-literal data), OR the call enables shell execution
  (``shell=True`` / truthy literal / known-True variable / ``**{'shell': True}``,
  ``os.system``, ``os.popen``, ``subprocess.getoutput``/``getstatusoutput``,
  ``os.exec*``), OR the call uses ``yaml.load`` without verified
  ``yaml.SafeLoader``/``yaml.CSafeLoader``, OR the call loads a
  pickle/checkpoint file directly from disk (``torch.load`` without
  ``weights_only=True``, ``joblib.load``).

The lattice is a finite three-element chain (``CLEAN < UNKNOWN < TAINTED``)
with monotone ascending join, bounded fixed-point iteration (``max_iters=3``
by default), sound widening on non-convergence, and bounded expression
recursion (``_MAX_EXPR_DEPTH=128``).
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final, Literal

CONFIDENCE_CONFIRMED: Final[Literal["CONFIRMED_RISK"]] = "CONFIRMED_RISK"
CONFIDENCE_REVIEW: Final[Literal["REVIEW"]] = "REVIEW"
CONFIDENCE_SAFE: Final[Literal["SAFE"]] = "SAFE"

ConfidenceLabel = Literal["CONFIRMED_RISK", "REVIEW", "SAFE"]
SafeSerializationTag = Literal["", "pickle", "marshal"]
ShellFlagState = Literal["absent", "literal_false", "true", "unknown"]
_ScopeKind = Literal["module", "class", "class_method", "func", "nested_func"]

DEFAULT_MAX_ITERS: Final[int] = 3
_MAX_CHAIN_STEPS: Final[int] = 8
_MAX_COLLECTION_ITEMS: Final[int] = 64
_MAX_EXPR_DEPTH: Final[int] = 128

# Bitmask lattice for boolean / truthiness tracking on shell= and **opts dicts.
_BOOL_NONE: Final[int] = 0
_BOOL_FALSE: Final[int] = 1
_BOOL_UNKNOWN: Final[int] = 2
_BOOL_TRUE: Final[int] = 4

_SUBPROCESS_CALLS: Final[frozenset[str]] = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_IMPLICIT_SHELL_CALLS: Final[frozenset[str]] = frozenset(
    {"subprocess.getoutput", "subprocess.getstatusoutput"}
)
_OS_SHELL_CALLS: Final[frozenset[str]] = frozenset(
    {
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
    }
)
_EVAL_CALLS: Final[frozenset[str]] = frozenset(
    {"eval", "exec", "builtins.eval", "builtins.exec"}
)
_COMPILE_CALLS: Final[frozenset[str]] = frozenset({"compile", "builtins.compile"})
_FILE_DESERIALIZER_CALLS: Final[frozenset[str]] = frozenset(
    {"torch.load", "joblib.load"}
)
_PICKLE_BYTES_LOADS: Final[frozenset[str]] = frozenset(
    {"pickle.loads", "_pickle.loads"}
)
_MARSHAL_BYTES_LOADS: Final[frozenset[str]] = frozenset({"marshal.loads"})
_STREAM_DESERIALIZER_CALLS: Final[frozenset[str]] = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "dill.load",
        "dill.loads",
        "marshal.load",
        "marshal.loads",
    }
)
_YAML_LOAD_CALLS: Final[frozenset[str]] = frozenset({"yaml.load"})
_SAFE_YAML_LOADERS: Final[frozenset[str]] = frozenset(
    {
        "yaml.SafeLoader",
        "yaml.CSafeLoader",
        "yaml.loader.SafeLoader",
        "yaml.loader.CSafeLoader",
        "yaml.cyaml.CSafeLoader",
    }
)
_BUILTINS_ROOTS: Final[frozenset[str]] = frozenset({"__builtins__", "builtins"})
_GETATTR_CALLS: Final[frozenset[str]] = frozenset({"getattr", "builtins.getattr"})
_SUBPROCESS_ENV_KEYWORDS: Final[tuple[str, ...]] = ("executable", "env", "cwd")

_ALL_SINK_CALLS: Final[frozenset[str]] = (
    _SUBPROCESS_CALLS
    | _IMPLICIT_SHELL_CALLS
    | _OS_SHELL_CALLS
    | _EVAL_CALLS
    | _COMPILE_CALLS
    | _FILE_DESERIALIZER_CALLS
    | _STREAM_DESERIALIZER_CALLS
    | _YAML_LOAD_CALLS
)

_TAINT_ATTRS: Final[frozenset[str]] = frozenset(
    {
        "sys.argv",
        "os.environ",
        "sys.stdin",
        "sys.stdin.buffer",
    }
)
_CLEAN_ATTRS: Final[frozenset[str]] = frozenset(
    {
        "codecs.BOM_UTF8",
        "codecs.BOM_UTF16",
        "codecs.BOM_UTF16_LE",
        "codecs.BOM_UTF16_BE",
        "codecs.BOM_UTF32",
        "codecs.BOM_UTF32_LE",
        "codecs.BOM_UTF32_BE",
        "string.ascii_letters",
        "string.ascii_lowercase",
        "string.ascii_uppercase",
        "string.digits",
        "string.hexdigits",
        "string.octdigits",
        "string.punctuation",
        "string.whitespace",
        "os.sep",
        "os.linesep",
        "os.pathsep",
        "os.devnull",
        "sys.executable",
        "sys.platform",
        "sys.version",
    }
)
_CLEAN_NAMES: Final[frozenset[str]] = frozenset({"__file__", "__name__", "__debug__"})

_TAINT_SOURCE_CALLS: Final[frozenset[str]] = frozenset(
    {
        "input",
        "builtins.input",
        "os.getenv",
        "os.environ.get",
        "os.environ.pop",
        "os.environ.items",
        "os.environ.keys",
        "os.environ.values",
        "os.fdopen",
        "os.read",
        "open",
        "builtins.open",
        "io.open",
        "codecs.open",
        "gzip.open",
        "bz2.open",
        "lzma.open",
        "Path.open",
        "pathlib.Path.open",
        "pathlib.PosixPath.open",
        "pathlib.WindowsPath.open",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "urllib.urlopen",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.delete",
        "requests.head",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
        "httpx.delete",
        "httpx.head",
        "httpx.request",
        "socket.socket",
        "socket.create_connection",
    }
)
_TAINT_SOURCE_ROOTS: Final[frozenset[str]] = frozenset(
    {"urllib", "http.client", "requests", "httpx"}
)
_TAINT_METHOD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "open",
        "recv",
        "recvfrom",
        "recv_into",
        "recvmsg",
        "makefile",
        "read",
        "readline",
        "readlines",
        "readinto",
        "read_text",
        "read_bytes",
    }
)
_DECODER_CALLS: Final[frozenset[str]] = frozenset(
    {
        "base64.b64decode",
        "base64.urlsafe_b64decode",
        "base64.b85decode",
        "base64.b32decode",
        "base64.b16decode",
        "base64.a85decode",
        "codecs.decode",
        "zlib.decompress",
        "marshal.loads",
        "binascii.unhexlify",
        "bytes.fromhex",
    }
)

_SAFE_PURE_CALLS: Final[frozenset[str]] = frozenset(
    {
        "str",
        "bytes",
        "int",
        "float",
        "bool",
        "repr",
        "ascii",
        "len",
        "tuple",
        "list",
        "set",
        "frozenset",
        "dict",
        "range",
        "enumerate",
        "zip",
        "sorted",
        "reversed",
        "min",
        "max",
        "sum",
        "abs",
        "round",
        "chr",
        "ord",
        "hex",
        "oct",
        "bin",
        "memoryview",
        "Path",
        "pathlib.Path",
        "pathlib.PurePath",
        "pathlib.PosixPath",
        "pathlib.WindowsPath",
        "os.path.join",
        "os.path.dirname",
        "os.path.basename",
        "os.path.normpath",
        "os.path.splitext",
        "os.path.split",
        "os.path.commonpath",
        "posixpath.join",
        "ntpath.join",
        "textwrap.dedent",
        "textwrap.indent",
        "shlex.join",
        "shlex.quote",
        "re.escape",
    }
)
_SAFE_PURE_METHODS: Final[frozenset[str]] = frozenset(
    {
        "join",
        "format",
        "format_map",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "capitalize",
        "casefold",
        "swapcase",
        "replace",
        "split",
        "rsplit",
        "splitlines",
        "partition",
        "rpartition",
        "encode",
        "decode",
        "startswith",
        "endswith",
        "zfill",
        "center",
        "ljust",
        "rjust",
        "count",
        "find",
        "rfind",
        "index",
        "rindex",
        "with_name",
        "with_suffix",
        "with_stem",
        "resolve",
        "as_posix",
        "copy",
        "keys",
        "values",
        "items",
        "get",
    }
)
_SAFE_PURE_PATH_ATTRS: Final[frozenset[str]] = frozenset(
    {"parent", "name", "stem", "suffix", "root", "anchor"}
)
_MUTATOR_METHODS: Final[frozenset[str]] = frozenset(
    {"append", "extend", "insert", "update", "setdefault", "write", "writelines"}
)
_GLOBAL_MUTATOR_METHODS: Final[frozenset[str]] = _MUTATOR_METHODS | frozenset(
    {"pop", "popitem", "clear", "remove", "add", "discard", "sort", "reverse"}
)
_UNBOUND_MUTATORS: Final[frozenset[str]] = frozenset(
    {
        "list.append",
        "list.extend",
        "list.insert",
        "dict.update",
        "dict.setdefault",
        "set.add",
        "set.update",
        "io.StringIO.write",
        "io.StringIO.writelines",
        "io.BytesIO.write",
        "io.BytesIO.writelines",
    }
)
_GLOBAL_UNBOUND_MUTATORS: Final[frozenset[str]] = _UNBOUND_MUTATORS | frozenset(
    {
        "list.pop",
        "list.clear",
        "list.remove",
        "list.sort",
        "list.reverse",
        "dict.pop",
        "dict.popitem",
        "dict.clear",
        "set.discard",
        "set.remove",
        "set.pop",
        "set.clear",
    }
)
_TAINTED_RESPONSE_ATTRS: Final[frozenset[str]] = frozenset(
    {"text", "content", "body", "data", "buffer"}
)
_MEMORY_BUFFER_CTORS: Final[frozenset[str]] = frozenset({"io.StringIO", "io.BytesIO"})


class TaintLevel(IntEnum):
    """Three-state monotone ascending taint lattice."""

    CLEAN = 0
    UNKNOWN = 1
    TAINTED = 2


@dataclass(frozen=True, slots=True)
class TaintOrigin:
    """Lineage metadata carried by a ``TAINTED`` lattice value.

    Attributes:
        line_no: One-based line number where untrusted data entered the flow.
        label: Short human-readable source name (for example ``os.environ``).
        chain: Ordered variable or propagator names between source and sink.
    """

    line_no: int
    label: str
    chain: tuple[str, ...] = ()

    def with_step(self, step: str) -> TaintOrigin:
        """Append one propagation step unless it duplicates the tail or caps out."""

        if not step:
            return self
        if self.chain and self.chain[-1] == step:
            return self
        if len(self.chain) >= _MAX_CHAIN_STEPS:
            return self
        return TaintOrigin(self.line_no, self.label, self.chain + (step,))

    def format_trace(self, sink_name: str, sink_line: int) -> str:
        """Render ``Source (line X) -> var1 -> ... -> Sink (line Y)``."""

        parts = [f"{self.label} (line {self.line_no})"]
        parts.extend(self.chain)
        parts.append(f"{sink_name} (line {sink_line})")
        return " -> ".join(parts)


@dataclass(frozen=True, slots=True)
class _AbstractValue:
    """Lattice element pairing taint level with optional origin and serialization tag."""

    level: TaintLevel
    origin: TaintOrigin | None = None
    safe_serialization: SafeSerializationTag = ""

    def without_tag(self) -> _AbstractValue:
        """Return an equivalent value without a safe-serialization proof tag."""

        if not self.safe_serialization:
            return self
        return _AbstractValue(self.level, self.origin, "")

    def with_step(self, step: str) -> _AbstractValue:
        """Record one propagation step on a ``TAINTED`` value while keeping ``CLEAN`` tags."""

        if self.level is TaintLevel.CLEAN:
            return self
        if self.level is not TaintLevel.TAINTED or self.origin is None:
            return self.without_tag()
        return _AbstractValue(self.level, self.origin.with_step(step), "")


_CLEAN: Final[_AbstractValue] = _AbstractValue(TaintLevel.CLEAN)
_UNKNOWN: Final[_AbstractValue] = _AbstractValue(TaintLevel.UNKNOWN)


def _tainted(line_no: int, label: str, chain: tuple[str, ...] = ()) -> _AbstractValue:
    """Build a ``TAINTED`` value with validated origin metadata."""

    return _AbstractValue(
        TaintLevel.TAINTED,
        TaintOrigin(max(1, int(line_no)), label, chain),
        "",
    )


def _join(left: _AbstractValue, right: _AbstractValue) -> _AbstractValue:
    """Monotone ascending lattice join of two abstract values."""

    if left.level is TaintLevel.TAINTED and right.level is TaintLevel.TAINTED:
        if left.origin is None:
            return right
        if right.origin is None:
            return left
        # Prefer the earlier source deterministically so traces stay stable across runs.
        chosen = (
            left.origin
            if (left.origin.line_no, left.origin.label, left.origin.chain)
            <= (right.origin.line_no, right.origin.label, right.origin.chain)
            else right.origin
        )
        return _AbstractValue(TaintLevel.TAINTED, chosen, "")
    if left.level is TaintLevel.TAINTED:
        return left
    if right.level is TaintLevel.TAINTED:
        return right
    if left.level is TaintLevel.UNKNOWN or right.level is TaintLevel.UNKNOWN:
        return _UNKNOWN
    tag: SafeSerializationTag = (
        left.safe_serialization
        if left.safe_serialization and left.safe_serialization == right.safe_serialization
        else ""
    )
    return _AbstractValue(TaintLevel.CLEAN, None, tag)


def _join_all(values: list[_AbstractValue] | tuple[_AbstractValue, ...]) -> _AbstractValue:
    """Join zero or more values; an empty collection is ``CLEAN``."""

    if not values:
        return _CLEAN
    result = values[0]
    for item in values[1:]:
        result = _join(result, item)
    return result


@dataclass(frozen=True, slots=True)
class TaintVerdict:
    """Classification returned for a single sink call site.

    Attributes:
        confidence: ``CONFIRMED_RISK``, ``REVIEW``, or ``SAFE``.
        level: Lattice state of the decisive sink operand.
        reason: Concise explanation of why the tier was assigned.
        trace: Source-to-sink lineage string when ``TAINTED`` data reached the sink.
        origin: Structured origin metadata when available.
    """

    confidence: ConfidenceLabel
    level: TaintLevel
    reason: str
    trace: str = ""
    origin: TaintOrigin | None = None


@dataclass(frozen=True, slots=True)
class _CallSnapshot:
    """Flow-sensitive argument and shell-flag values captured at one call site."""

    args: tuple[_AbstractValue, ...]
    keywords: tuple[tuple[str, _AbstractValue], ...]
    combined_arg: _AbstractValue
    has_starred_args: bool = False
    has_kwargs_unpack: bool = False
    shell_flag: ShellFlagState = "absent"
    resolved_callee: str = ""


_SHELL_RANK: Final[Mapping[ShellFlagState, int]] = {
    "absent": 0,
    "literal_false": 1,
    "unknown": 2,
    "true": 3,
}


def _merge_shell_flag(left: ShellFlagState, right: ShellFlagState) -> ShellFlagState:
    """Conservatively merge two shell-flag classifications across loop passes."""

    return left if _SHELL_RANK[left] >= _SHELL_RANK[right] else right


def _merge_snapshots(prev: _CallSnapshot, curr: _CallSnapshot) -> _CallSnapshot:
    """Monotonically merge two snapshots of the same call node across loop passes."""

    max_args = max(len(prev.args), len(curr.args))
    merged_args: list[_AbstractValue] = []
    for idx in range(max_args):
        left = prev.args[idx] if idx < len(prev.args) else _UNKNOWN
        right = curr.args[idx] if idx < len(curr.args) else _UNKNOWN
        merged_args.append(_join(left, right))
    prev_kw = dict(prev.keywords)
    curr_kw = dict(curr.keywords)
    merged_kw = tuple(
        (key, _join(prev_kw.get(key, _UNKNOWN), curr_kw.get(key, _UNKNOWN)))
        for key in sorted(prev_kw.keys() | curr_kw.keys())
    )
    resolved = curr.resolved_callee or prev.resolved_callee
    return _CallSnapshot(
        args=tuple(merged_args),
        keywords=merged_kw,
        combined_arg=_join(prev.combined_arg, curr.combined_arg),
        has_starred_args=prev.has_starred_args or curr.has_starred_args,
        has_kwargs_unpack=prev.has_kwargs_unpack or curr.has_kwargs_unpack,
        shell_flag=_merge_shell_flag(prev.shell_flag, curr.shell_flag),
        resolved_callee=resolved,
    )


@dataclass(slots=True)
class _FlowState:
    """Combined intra-procedural abstract state carried through one control-flow path."""

    env: dict[str, _AbstractValue] = field(default_factory=dict)
    bool_env: dict[str, int] = field(default_factory=dict)
    dict_shell_env: dict[str, int] = field(default_factory=dict)
    callable_env: dict[str, str] = field(default_factory=dict)
    alias_sets: dict[str, frozenset[str]] = field(default_factory=dict)

    def copy(self) -> _FlowState:
        """Return a shallow clone (all value entries are immutable)."""

        return _FlowState(
            env=dict(self.env),
            bool_env=dict(self.bool_env),
            dict_shell_env=dict(self.dict_shell_env),
            callable_env=dict(self.callable_env),
            alias_sets=dict(self.alias_sets),
        )


def _merge_bool_maps(left: Mapping[str, int], right: Mapping[str, int]) -> dict[str, int]:
    """Merge boolean bitmask maps, defaulting missing names to ``_BOOL_UNKNOWN``."""

    merged: dict[str, int] = {}
    for key in left.keys() | right.keys():
        merged[key] = left.get(key, _BOOL_UNKNOWN) | right.get(key, _BOOL_UNKNOWN)
    return merged


def _merge_dict_shell_maps(left: Mapping[str, int], right: Mapping[str, int]) -> dict[str, int]:
    """Merge dict ``'shell'`` bitmask maps, treating missing names as ``_BOOL_UNKNOWN``."""

    merged: dict[str, int] = {}
    for key in left.keys() | right.keys():
        merged[key] = left.get(key, _BOOL_UNKNOWN) | right.get(key, _BOOL_UNKNOWN)
    return merged


def _merge_callable_maps(left: Mapping[str, str], right: Mapping[str, str]) -> dict[str, str]:
    """Merge local callable alias maps, retaining any resolved sink binding."""

    merged: dict[str, str] = {}
    for key in left.keys() | right.keys():
        lval = left.get(key, "")
        rval = right.get(key, "")
        if lval and rval:
            if _is_sink_name(lval):
                merged[key] = lval
            elif _is_sink_name(rval):
                merged[key] = rval
            else:
                merged[key] = lval if lval == rval else ""
        else:
            merged[key] = lval or rval
    return merged


def _merge_alias_sets(
    left: Mapping[str, frozenset[str]],
    right: Mapping[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Union container alias sets across control-flow branches."""

    merged: dict[str, frozenset[str]] = {}
    for key in left.keys() | right.keys():
        merged[key] = left.get(key, frozenset()) | right.get(key, frozenset())
    return merged


def _merge_states(left: _FlowState, right: _FlowState) -> _FlowState:
    """Merge two control-flow branch states conservatively."""

    return _FlowState(
        env=_merge_envs(left.env, right.env),
        bool_env=_merge_bool_maps(left.bool_env, right.bool_env),
        dict_shell_env=_merge_dict_shell_maps(left.dict_shell_env, right.dict_shell_env),
        callable_env=_merge_callable_maps(left.callable_env, right.callable_env),
        alias_sets=_merge_alias_sets(left.alias_sets, right.alias_sets),
    )


def _merge_many_states(states: list[_FlowState]) -> _FlowState:
    """Merge one or more control-flow states."""

    if not states:
        return _FlowState()
    merged = states[0].copy()
    for state in states[1:]:
        merged = _merge_states(merged, state)
    return merged


def _state_equals(left: _FlowState, right: _FlowState) -> bool:
    """Check exact equality of two flow states for fixed-point convergence."""

    return (
        _env_equals(left.env, right.env)
        and left.bool_env == right.bool_env
        and left.dict_shell_env == right.dict_shell_env
        and left.callable_env == right.callable_env
        and left.alias_sets == right.alias_sets
    )


def _unlink_alias(state: _FlowState, name: str) -> None:
    """Remove ``name`` from its current container alias equivalence set on rebind."""

    members = state.alias_sets.pop(name, None)
    if not members:
        return
    reduced = members - {name}
    for member in reduced:
        if len(reduced) <= 1:
            state.alias_sets.pop(member, None)
        else:
            state.alias_sets[member] = reduced


def _link_alias(state: _FlowState, target_name: str, source_name: str) -> None:
    """Join ``target_name`` into ``source_name``'s container alias set."""

    if target_name == source_name:
        return
    _unlink_alias(state, target_name)
    src_group = state.alias_sets.get(source_name, frozenset({source_name}))
    combined = src_group | {target_name}
    for member in combined:
        state.alias_sets[member] = combined


def _propagate_mutation(state: _FlowState, target_name: str, delta: _AbstractValue) -> None:
    """Propagate an in-place mutation to ``target_name`` and all of its aliases."""

    members = state.alias_sets.get(target_name, frozenset({target_name}))
    for member in members:
        prev = state.env.get(member, _UNKNOWN)
        mutated = _join(prev, delta).without_tag()
        state.env[member] = mutated.with_step(member)


def _collect_comp_walrus_targets(node: ast.AST) -> set[str]:
    """Collect PEP 572 ``NamedExpr`` targets inside a comprehension, stopping at lambdas."""

    targets: set[str] = set()
    stack: list[ast.AST] = list(ast.iter_child_nodes(node))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(current, ast.NamedExpr) and isinstance(current.target, ast.Name):
            targets.add(current.target.id)
        stack.extend(ast.iter_child_nodes(current))
    return targets


def _collect_assigned_names(stmts: list[ast.stmt]) -> set[str]:
    """Collect variable names assigned or mutated inside a loop body without crossing defs."""

    names: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if isinstance(node.value, ast.Name):
                names.add(node.value.id)
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in _MUTATOR_METHODS
                and isinstance(node.func.value, ast.Name)
            ):
                names.add(node.func.value.id)
        stack.extend(ast.iter_child_nodes(node))
    return names


@dataclass(frozen=True, slots=True)
class FunctionTaintMap:
    """Analyzed taint state produced by :func:`analyze_tree`.

    Attributes:
        max_iters: Maximum fixed-point iterations enforced per scope.
        scope_vars: Converged taint level per ``(scope_qualname, variable_name)``.
        module_constants: Module-level ``ALL_CAPS`` names proven immutable ``CLEAN``.
    """

    max_iters: int
    scope_vars: Mapping[str, Mapping[str, TaintLevel]]
    module_constants: frozenset[str]
    _scope_envs: Mapping[str, Mapping[str, _AbstractValue]]
    _call_snapshots: Mapping[int, _CallSnapshot]
    _aliases: Mapping[str, str]
    _scope_bool_envs: Mapping[str, Mapping[str, int]] = field(default_factory=dict)
    _scope_dict_shell_envs: Mapping[str, Mapping[str, int]] = field(default_factory=dict)
    _scope_callable_envs: Mapping[str, Mapping[str, str]] = field(default_factory=dict)

    def env_for_scope(self, scope: str) -> Mapping[str, TaintLevel]:
        """Return converged variable taint levels for ``scope`` (``""`` for module level)."""

        return self.scope_vars.get(scope, {})


def _dotted(node: ast.AST) -> str:
    """Return dotted spelling of a ``Name`` or ``Attribute`` chain, else ``""``."""

    parts: list[str] = []
    current: ast.AST | None = node
    while current is not None:
        if isinstance(current, ast.Name):
            parts.append(current.id)
            break
        if isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
            continue
        return ""
    parts.reverse()
    return ".".join(parts)


def _resolve(name: str, aliases: Mapping[str, str]) -> str:
    """Resolve a dotted call or attribute name through module import aliases."""

    if not name:
        return ""
    if name in aliases:
        return aliases[name]
    root, _dot, rest = name.partition(".")
    if root in aliases:
        base = aliases[root]
        return f"{base}.{rest}" if rest else base
    return name


def _is_sink_name(resolved: str) -> bool:
    """Return True when a resolved dotted callee name belongs to the sink set."""

    return bool(resolved) and (resolved in _ALL_SINK_CALLS or resolved.startswith("os.exec"))


def _resolve_builtins_target(node: ast.AST, aliases: Mapping[str, str]) -> bool:
    """Return True when ``node`` refers to ``__builtins__`` or ``builtins``."""

    dotted = _dotted(node)
    if dotted:
        resolved = _resolve(dotted, aliases)
        if resolved in _BUILTINS_ROOTS:
            return True
    if (
        isinstance(node, ast.Call)
        and _resolve(_dotted(node.func), aliases) in {"__import__", "builtins.__import__"}
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "builtins"
    ):
        return True
    return False


def resolve_direct_sink_call(call_node: ast.Call, aliases: Mapping[str, str]) -> str:
    """Resolve a call whose callee is ``getattr(__builtins__, "...")`` or similar."""

    func = call_node.func
    if isinstance(func, ast.Call):
        func_name = _resolve(_dotted(func.func), aliases)
        if func_name in _GETATTR_CALLS and len(func.args) >= 2:
            if (
                _resolve_builtins_target(func.args[0], aliases)
                and isinstance(func.args[1], ast.Constant)
                and isinstance(func.args[1].value, str)
            ):
                candidate = f"builtins.{func.args[1].value}"
                if _is_sink_name(candidate):
                    return candidate
                bare = func.args[1].value
                if _is_sink_name(bare):
                    return f"builtins.{bare}"
    if (
        isinstance(func, ast.Subscript)
        and _resolve_builtins_target(func.value, aliases)
        and isinstance(func.slice, ast.Constant)
        and isinstance(func.slice.value, str)
    ):
        candidate = f"builtins.{func.slice.value}"
        if _is_sink_name(candidate):
            return candidate
    return ""


def _resolve_callable_expr(
    node: ast.AST,
    aliases: Mapping[str, str],
    callable_env: Mapping[str, str],
) -> str:
    """Resolve a callable expression to a known dotted builtin/sink name if possible."""

    dotted = _dotted(node)
    if dotted:
        resolved = _resolve(dotted, aliases)
        if _is_sink_name(resolved):
            return resolved
        if isinstance(node, ast.Name) and node.id in callable_env:
            return callable_env[node.id]
    if isinstance(node, ast.Call):
        func_name = _resolve(_dotted(node.func), aliases)
        if func_name in _GETATTR_CALLS and len(node.args) >= 2:
            if (
                _resolve_builtins_target(node.args[0], aliases)
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                candidate = f"builtins.{node.args[1].value}"
                if _is_sink_name(candidate):
                    return candidate
    if (
        isinstance(node, ast.Subscript)
        and _resolve_builtins_target(node.value, aliases)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
    ):
        candidate = f"builtins.{node.slice.value}"
        if _is_sink_name(candidate):
            return candidate
    return ""


def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
    """Collect import aliases across an AST without executing imports."""

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".", 1)[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom):
            if node.module is None or node.level:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _is_all_caps(name: str) -> bool:
    """Return True when ``name`` follows ``ALL_CAPS`` constant naming."""

    if not name or name[0].isdigit():
        return False
    has_upper = False
    for char in name:
        if "A" <= char <= "Z":
            has_upper = True
        elif ("0" <= char <= "9") or char == "_":
            continue
        else:
            return False
    return has_upper


def _is_strict_literal_falsy(node: ast.AST) -> bool:
    """Return True only for literal ``False``, ``None``, ``0``, or ``""``."""

    if not isinstance(node, ast.Constant):
        return False
    val = node.value
    if val is False or val is None:
        return True
    if type(val) is int and val == 0:
        return True
    if type(val) is str and val == "":
        return True
    return False


def _is_strict_literal_truthy(node: ast.AST) -> bool:
    """Return True for clearly truthy constant literals (``True``, non-zero int/float, non-empty str/bytes)."""

    if not isinstance(node, ast.Constant):
        return False
    val = node.value
    if val is True:
        return True
    if type(val) in (int, float) and val != 0:
        return True
    if isinstance(val, (str, bytes)) and len(val) > 0:
        return True
    return False


def _keyword_flag(call: ast.Call, keyword: str, expected: bool) -> bool:
    """Return True when ``call`` sets ``keyword`` literally with no ``**kwargs`` unpacking."""

    if any(item.arg is None for item in call.keywords):
        return False
    for item in call.keywords:
        if item.arg == keyword:
            return isinstance(item.value, ast.Constant) and item.value.value is expected
    return False


def is_safe_yaml_loader(call: ast.Call, aliases: Mapping[str, str]) -> bool:
    """Return True when ``yaml.load`` strictly passes ``yaml.SafeLoader`` or ``yaml.CSafeLoader``.

    Rejects spoofed classes (such as ``Fake.SafeLoader``), starred positional
    arguments, and ``**kwargs`` unpacking.
    """

    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if any(item.arg is None for item in call.keywords):
        return False
    loader: ast.AST | None = None
    for item in call.keywords:
        if item.arg == "Loader":
            loader = item.value
            break
    if loader is None and len(call.args) >= 2:
        loader = call.args[1]
    if loader is None:
        return False
    name = _dotted(loader)
    if not name:
        return False
    resolved = _resolve(name, aliases)
    return resolved in _SAFE_YAML_LOADERS


def _yaml_uses_safe_loader(call: ast.Call, aliases: Mapping[str, str] | None = None) -> bool:
    """Backward-compatible wrapper around :func:`is_safe_yaml_loader`."""

    return is_safe_yaml_loader(call, {} if aliases is None else aliases)


def _env_equals(left: Mapping[str, _AbstractValue], right: Mapping[str, _AbstractValue]) -> bool:
    """Compare two variable environments for fixed-point convergence."""

    if left.keys() != right.keys():
        return False
    for key, lval in left.items():
        if right[key] != lval:
            return False
    return True


def _merge_envs(
    left: Mapping[str, _AbstractValue],
    right: Mapping[str, _AbstractValue],
) -> dict[str, _AbstractValue]:
    """Merge two control-flow branch environments conservatively."""

    merged: dict[str, _AbstractValue] = {}
    for key in left.keys() | right.keys():
        merged[key] = _join(left.get(key, _UNKNOWN), right.get(key, _UNKNOWN))
    return merged


def _is_sink_call(call: ast.Call, aliases: Mapping[str, str]) -> bool:
    """Return True when ``call`` resolves directly to a taint-tracked sink."""

    resolved = _resolve(_dotted(call.func), aliases) or resolve_direct_sink_call(call, aliases)
    return _is_sink_name(resolved)


def _extract_param_names(args: ast.arguments) -> tuple[str, ...]:
    """Collect every parameter identifier bound by a function signature."""

    names: list[str] = [param.arg for param in args.posonlyargs]
    names.extend(param.arg for param in args.args)
    if args.vararg is not None:
        names.append(args.vararg.arg)
    names.extend(param.arg for param in args.kwonlyargs)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return tuple(names)


def _collect_store_del_names(target: ast.AST) -> set[str]:
    """Collect every ``ast.Name`` identifier appearing inside an assignment or delete target."""

    found: set[str] = set()
    stack: list[ast.AST] = [target]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Name):
            found.add(current.id)
        elif isinstance(current, (ast.Subscript, ast.Attribute)):
            # Only collect the base container name, never slice/index expressions.
            base = current.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name):
                found.add(base.id)
        else:
            stack.extend(ast.iter_child_nodes(current))
    return found


def _collect_dict_shell_from_expr(
    node: ast.AST,
    bool_env: Mapping[str, int],
    dict_shell_env: Mapping[str, int],
    depth: int = 0,
) -> int:
    """Extract the ``'shell'`` key truthiness bitmask from a dict expression.

    Returns ``_BOOL_NONE`` when ``node`` is a literal dict with no ``'shell'`` key
    and no unknown unpacks, otherwise a bitmask of ``_BOOL_FALSE`` /
    ``_BOOL_UNKNOWN`` / ``_BOOL_TRUE``.
    """

    if depth >= _MAX_EXPR_DEPTH:
        return _BOOL_UNKNOWN
    if isinstance(node, ast.Name):
        return dict_shell_env.get(node.id, _BOOL_UNKNOWN)
    if isinstance(node, ast.Dict):
        state = _BOOL_NONE
        for key, val in zip(node.keys[:_MAX_COLLECTION_ITEMS], node.values[:_MAX_COLLECTION_ITEMS]):
            if key is None:
                state |= _collect_dict_shell_from_expr(val, bool_env, dict_shell_env, depth + 1)
            elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                if key.value == "shell":
                    state |= _eval_bool_expr(val, bool_env, depth + 1)
            else:
                state |= _BOOL_UNKNOWN
        if len(node.values) > _MAX_COLLECTION_ITEMS:
            state |= _BOOL_UNKNOWN
        return state
    if isinstance(node, ast.Call):
        func_name = _dotted(node.func)
        if func_name == "dict":
            state = _BOOL_NONE
            if node.args:
                if len(node.args) == 1:
                    state |= _collect_dict_shell_from_expr(
                        node.args[0], bool_env, dict_shell_env, depth + 1
                    )
                else:
                    state |= _BOOL_UNKNOWN
            for kw in node.keywords:
                if kw.arg is None:
                    state |= _collect_dict_shell_from_expr(
                        kw.value, bool_env, dict_shell_env, depth + 1
                    )
                elif kw.arg == "shell":
                    state |= _eval_bool_expr(kw.value, bool_env, depth + 1)
            return state
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "copy"
            and isinstance(node.func.value, ast.Name)
        ):
            return dict_shell_env.get(node.func.value.id, _BOOL_UNKNOWN)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _collect_dict_shell_from_expr(
            node.left, bool_env, dict_shell_env, depth + 1
        ) | _collect_dict_shell_from_expr(node.right, bool_env, dict_shell_env, depth + 1)
    if isinstance(node, ast.IfExp):
        return _collect_dict_shell_from_expr(
            node.body, bool_env, dict_shell_env, depth + 1
        ) | _collect_dict_shell_from_expr(node.orelse, bool_env, dict_shell_env, depth + 1)
    return _BOOL_UNKNOWN


def _eval_bool_expr(node: ast.AST, bool_env: Mapping[str, int], depth: int = 0) -> int:
    """Evaluate truthiness of an expression as a ``_BOOL_*`` bitmask."""

    if depth >= _MAX_EXPR_DEPTH:
        return _BOOL_UNKNOWN
    if isinstance(node, ast.Constant):
        if _is_strict_literal_falsy(node):
            return _BOOL_FALSE
        if _is_strict_literal_truthy(node):
            return _BOOL_TRUE
        return _BOOL_UNKNOWN
    if isinstance(node, ast.Name):
        return bool_env.get(node.id, _BOOL_UNKNOWN)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _eval_bool_expr(node.operand, bool_env, depth + 1)
        result = _BOOL_NONE
        if inner & _BOOL_FALSE:
            result |= _BOOL_TRUE
        if inner & _BOOL_TRUE:
            result |= _BOOL_FALSE
        if inner & _BOOL_UNKNOWN:
            result |= _BOOL_UNKNOWN
        return result or _BOOL_UNKNOWN
    if isinstance(node, ast.BoolOp):
        parts = [_eval_bool_expr(val, bool_env, depth + 1) for val in node.values]
        if isinstance(node.op, ast.Or):
            result = _BOOL_NONE
            for part in parts:
                if part == _BOOL_TRUE:
                    return _BOOL_TRUE
                result |= part
            return result or _BOOL_UNKNOWN
        if isinstance(node.op, ast.And):
            result = _BOOL_NONE
            for part in parts:
                if part == _BOOL_FALSE:
                    return _BOOL_FALSE
                result |= part
            return result or _BOOL_UNKNOWN
    if isinstance(node, ast.IfExp):
        return _eval_bool_expr(node.body, bool_env, depth + 1) | _eval_bool_expr(
            node.orelse, bool_env, depth + 1
        )
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        if not node.elts:
            return _BOOL_FALSE
        if any(not isinstance(elt, ast.Starred) for elt in node.elts):
            return _BOOL_TRUE
        return _BOOL_UNKNOWN
    if isinstance(node, ast.Dict):
        if not node.keys:
            return _BOOL_FALSE
        if any(key is not None for key in node.keys):
            return _BOOL_TRUE
        return _BOOL_UNKNOWN
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "bool"
        and len(node.args) == 1
        and not node.keywords
    ):
        return _eval_bool_expr(node.args[0], bool_env, depth + 1)
    return _BOOL_UNKNOWN


def _evaluate_shell_flag(
    call: ast.Call,
    bool_env: Mapping[str, int],
    dict_shell_env: Mapping[str, int],
) -> ShellFlagState:
    """Classify the ``shell`` parameter of a ``subprocess.*`` call conservatively."""

    has_shell_kw = False
    has_kwargs = False
    result: ShellFlagState = "absent"
    for item in call.keywords:
        if item.arg is None:
            has_kwargs = True
            dict_state = _collect_dict_shell_from_expr(item.value, bool_env, dict_shell_env)
            if dict_state & _BOOL_TRUE:
                return "true"
            result = "unknown"
        elif item.arg == "shell":
            has_shell_kw = True
            if _is_strict_literal_falsy(item.value):
                result = _merge_shell_flag(result, "literal_false")
            else:
                bstate = _eval_bool_expr(item.value, bool_env)
                if bstate & _BOOL_TRUE:
                    return "true"
                result = "unknown"
    if has_kwargs:
        return "unknown" if result != "true" else "true"
    if not has_shell_kw:
        return "absent"
    return result


@dataclass(slots=True)
class _DeferredClosure:
    """Nested function queued until its enclosing scope converges (late binding)."""

    node: ast.FunctionDef | ast.AsyncFunctionDef
    qualname: str
    def_state: _FlowState
    saved_aliases: dict[str, str]


class _ScopeAnalyzer:
    """Stateful bounded intra-procedural analyzer over one parsed AST."""

    def __init__(self, aliases: Mapping[str, str], max_iters: int) -> None:
        self._aliases = dict(aliases)
        self._max_iters = max_iters
        self._module_constants: dict[str, _AbstractValue] = {}
        self._mutated_globals: set[str] = set()
        self._scope_envs: dict[str, dict[str, _AbstractValue]] = {}
        self._scope_bool_envs: dict[str, dict[str, int]] = {}
        self._scope_dict_shell_envs: dict[str, dict[str, int]] = {}
        self._scope_callable_envs: dict[str, dict[str, str]] = {}
        self._call_snapshots: dict[int, _CallSnapshot] = {}

    def run(self, tree: ast.AST) -> FunctionTaintMap:
        """Analyze module constants, statements, and all function/class scopes."""

        if isinstance(tree, ast.Module):
            self._collect_mutated_globals(tree)
            self._collect_module_constants(tree.body)
            module_state = _FlowState(env=dict(self._module_constants))
            deferred: list[_DeferredClosure] = []
            final_state = self._analyze_block(
                tree.body,
                module_state,
                scope_prefix="",
                scope_kind="module",
                lexical_state=None,
                deferred_closures=deferred,
            )
            self._flush_deferred_closures(deferred, final_state, scope_kind="func")
            self._scope_envs[""] = final_state.env
            self._scope_bool_envs[""] = final_state.bool_env
            self._scope_dict_shell_envs[""] = final_state.dict_shell_env
            self._scope_callable_envs[""] = final_state.callable_env
            # Drop any constant that lost CLEAN status during module-level evaluation.
            self._module_constants = {
                name: val
                for name, val in self._module_constants.items()
                if val.level is TaintLevel.CLEAN
                and name not in self._mutated_globals
                and final_state.env.get(name, _UNKNOWN).level is TaintLevel.CLEAN
            }
        elif isinstance(tree, ast.Expression):
            state = _FlowState()
            self._eval_expr(tree.body, state, record_sinks=True, _depth=0)
            self._record_scope_state("", state)
        elif isinstance(tree, ast.expr):
            state = _FlowState()
            self._eval_expr(tree, state, record_sinks=True, _depth=0)
            self._record_scope_state("", state)
        elif isinstance(tree, ast.stmt):
            deferred = []
            final_state = self._analyze_block(
                [tree],
                _FlowState(),
                scope_prefix="",
                scope_kind="module",
                lexical_state=None,
                deferred_closures=deferred,
            )
            self._flush_deferred_closures(deferred, final_state, scope_kind="func")
            self._record_scope_state("", final_state)
        else:
            self._record_scope_state("", _FlowState())

        scope_vars: dict[str, Mapping[str, TaintLevel]] = {
            scope: {name: val.level for name, val in env.items()}
            for scope, env in self._scope_envs.items()
        }
        clean_consts = frozenset(
            name
            for name, val in self._module_constants.items()
            if val.level is TaintLevel.CLEAN and name not in self._mutated_globals
        )
        return FunctionTaintMap(
            max_iters=self._max_iters,
            scope_vars=scope_vars,
            module_constants=clean_consts,
            _scope_envs=self._scope_envs,
            _call_snapshots=self._call_snapshots,
            _aliases=self._aliases,
            _scope_bool_envs=self._scope_bool_envs,
            _scope_dict_shell_envs=self._scope_dict_shell_envs,
            _scope_callable_envs=self._scope_callable_envs,
        )

    def _record_scope_state(self, scope: str, state: _FlowState) -> None:
        """Persist converged state maps for ``scope``."""

        self._scope_envs[scope] = state.env
        self._scope_bool_envs[scope] = state.bool_env
        self._scope_dict_shell_envs[scope] = state.dict_shell_env
        self._scope_callable_envs[scope] = state.callable_env

    def _collect_mutated_globals(self, tree: ast.Module) -> None:
        """Mark every ``ALL_CAPS`` name mutated anywhere outside a single top-level binding."""

        binding_counts: dict[str, int] = {}
        module_aliases: dict[str, set[str]] = {}

        def mark(name: str) -> None:
            worklist = [name]
            while worklist:
                current = worklist.pop()
                if current in self._mutated_globals:
                    continue
                self._mutated_globals.add(current)
                for aliased in module_aliases.get(current, ()):
                    if aliased not in self._mutated_globals:
                        worklist.append(aliased)

        # Pass 1: inspect top-level statements and nested module-level control flow.
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    target_name = stmt.targets[0].id
                    binding_counts[target_name] = binding_counts.get(target_name, 0) + 1
                    if binding_counts[target_name] > 1:
                        mark(target_name)
                    if isinstance(stmt.value, ast.Name) and _is_all_caps(stmt.value.id):
                        module_aliases.setdefault(target_name, set()).add(stmt.value.id)
                        module_aliases.setdefault(stmt.value.id, set()).add(target_name)
                else:
                    for target in stmt.targets:
                        for name in _collect_store_del_names(target):
                            mark(name)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    if isinstance(stmt.target, ast.Name):
                        target_name = stmt.target.id
                        binding_counts[target_name] = binding_counts.get(target_name, 0) + 1
                        if binding_counts[target_name] > 1:
                            mark(target_name)
                        if isinstance(stmt.value, ast.Name) and _is_all_caps(stmt.value.id):
                            module_aliases.setdefault(target_name, set()).add(stmt.value.id)
                            module_aliases.setdefault(stmt.value.id, set()).add(target_name)
                    else:
                        for name in _collect_store_del_names(stmt.target):
                            mark(name)
            elif isinstance(stmt, ast.AugAssign):
                for name in _collect_store_del_names(stmt.target):
                    mark(name)
            elif isinstance(stmt, ast.Delete):
                for target in stmt.targets:
                    for name in _collect_store_del_names(target):
                        mark(name)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                mark(stmt.name)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    if bound != "*":
                        mark(bound)
            else:
                # Any mutation inside nested module-level if/for/while/with/try/match disqualifies constants.
                stack: list[ast.AST] = [stmt]
                while stack:
                    node = stack.pop()
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        mark(node.name)
                        continue
                    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                        mark(node.id)
                    elif isinstance(node, ast.ExceptHandler) and node.name:
                        mark(node.name)
                    elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                        mark(node.name)
                    elif isinstance(node, ast.MatchMapping) and node.rest:
                        mark(node.rest)
                    elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                        mark(node.target.id)
                    elif isinstance(node, (ast.Import, ast.ImportFrom)):
                        for alias in node.names:
                            bound = alias.asname or alias.name.split(".", 1)[0]
                            if bound != "*":
                                mark(bound)
                    stack.extend(ast.iter_child_nodes(node))

        # Close mutations gathered during Pass 1 over all discovered aliases so
        # ordering (e.g. A mutated before B = A; C = B) never leaves a stale alias.
        closure_worklist = list(self._mutated_globals)
        while closure_worklist:
            current = closure_worklist.pop()
            for aliased in module_aliases.get(current, ()):
                if aliased not in self._mutated_globals:
                    self._mutated_globals.add(aliased)
                    closure_worklist.append(aliased)

        # Pass 2: walk entire AST (including functions/classes/comprehensions) for global
        # declarations, container mutations, walrus targets at module scope, and subscript writes.
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                for name in node.names:
                    mark(name)
            elif isinstance(node, ast.Call):
                dotted = _dotted(node.func)
                resolved = _resolve(dotted, self._aliases) if dotted else ""
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in _GLOBAL_MUTATOR_METHODS
                    and isinstance(node.func.value, ast.Name)
                    and resolved not in _TAINT_SOURCE_CALLS
                ):
                    mark(node.func.value.id)
                elif (
                    resolved in _GLOBAL_UNBOUND_MUTATORS
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                ):
                    mark(node.args[0].id)
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                for name in _collect_store_del_names(node):
                    if _is_all_caps(name):
                        mark(name)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                for name in _collect_store_del_names(node):
                    if _is_all_caps(name):
                        mark(name)

    def _collect_module_constants(self, body: list[ast.stmt]) -> None:
        """Seed module-level ``ALL_CAPS`` names bound strictly once to ``CLEAN`` values."""

        candidate_names: set[str] = set()
        for stmt in body:
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and _is_all_caps(stmt.targets[0].id)
                and stmt.targets[0].id not in self._mutated_globals
            ):
                candidate_names.add(stmt.targets[0].id)
            elif (
                isinstance(stmt, ast.AnnAssign)
                and stmt.value is not None
                and isinstance(stmt.target, ast.Name)
                and _is_all_caps(stmt.target.id)
                and stmt.target.id not in self._mutated_globals
            ):
                candidate_names.add(stmt.target.id)

        if not candidate_names:
            self._module_constants = {}
            return

        converged = False
        last_before: dict[str, _AbstractValue] = {}
        for _ in range(self._max_iters):
            before = dict(self._module_constants)
            last_before = before
            const_state = _FlowState(env=self._module_constants)
            for stmt in body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and stmt.targets[0].id in candidate_names
                ):
                    value = self._eval_expr(stmt.value, const_state, record_sinks=False, _depth=0)
                    target_id = stmt.targets[0].id
                    prev = self._module_constants.get(target_id)
                    self._module_constants[target_id] = value if prev is None else _join(prev, value)
                elif (
                    isinstance(stmt, ast.AnnAssign)
                    and stmt.value is not None
                    and isinstance(stmt.target, ast.Name)
                    and stmt.target.id in candidate_names
                ):
                    value = self._eval_expr(stmt.value, const_state, record_sinks=False, _depth=0)
                    target_id = stmt.target.id
                    prev = self._module_constants.get(target_id)
                    self._module_constants[target_id] = value if prev is None else _join(prev, value)
            if _env_equals(before, self._module_constants):
                converged = True
                break

        # On non-convergence, drop any binding that changed or is not yet proven CLEAN.
        self._module_constants = {
            name: val
            for name, val in self._module_constants.items()
            if val.level is TaintLevel.CLEAN
            and name not in self._mutated_globals
            and (converged or last_before.get(name) == val)
        }

    def _lookup_name(self, name: str, env: Mapping[str, _AbstractValue]) -> _AbstractValue:
        """Look up a variable name in the local env, falling back to immutable constants."""

        if name in _CLEAN_NAMES:
            return _CLEAN
        if name in env:
            return env[name].with_step(name)
        if name in self._module_constants:
            return self._module_constants[name]
        return _UNKNOWN

    def _build_function_entry_state(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        outer_state: _FlowState,
        scope_kind: _ScopeKind,
    ) -> _FlowState:
        """Build the initial abstract state for a function or method according to scope rules."""

        if scope_kind == "nested_func":
            entry = outer_state.copy()
        elif scope_kind == "class_method":
            # Methods never inherit class-body locals or lowercase module globals.
            entry = _FlowState(
                env={
                    key: val
                    for key, val in self._module_constants.items()
                    if val.level is TaintLevel.CLEAN
                }
            )
        else:
            # Top-level functions inherit verified ALL_CAPS CLEAN constants and TAINTED
            # module bindings only, so lowercase globals reassigned later never read CLEAN.
            entry = _FlowState(
                env={
                    key: val
                    for key, val in outer_state.env.items()
                    if val.level is TaintLevel.TAINTED
                    or (key in self._module_constants and val.level is TaintLevel.CLEAN)
                }
            )
        for name in _extract_param_names(node.args):
            entry.env[name] = _UNKNOWN
            entry.bool_env[name] = _BOOL_UNKNOWN
            entry.dict_shell_env[name] = _BOOL_UNKNOWN
            entry.callable_env.pop(name, None)
            _unlink_alias(entry, name)
        for global_name in self._find_local_globals(node):
            entry.env.pop(global_name, None)
            entry.bool_env.pop(global_name, None)
            entry.dict_shell_env.pop(global_name, None)
            entry.callable_env.pop(global_name, None)
            _unlink_alias(entry, global_name)
        return entry

    def _analyze_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        outer_state: _FlowState,
        qualname: str,
        scope_kind: _ScopeKind,
    ) -> None:
        """Analyze one function or async function body with isolated import aliases."""

        saved_aliases = dict(self._aliases)
        try:
            func_state = self._build_function_entry_state(node, outer_state, scope_kind)
            deferred: list[_DeferredClosure] = []
            final_state = self._analyze_block(
                node.body,
                func_state,
                scope_prefix=qualname,
                scope_kind=scope_kind,
                lexical_state=None,
                deferred_closures=deferred,
            )
            self._flush_deferred_closures(deferred, final_state, scope_kind="nested_func")
            self._record_scope_state(qualname, final_state)
        finally:
            self._aliases = saved_aliases

    def _flush_deferred_closures(
        self,
        deferred: list[_DeferredClosure],
        enclosing_final: _FlowState,
        *,
        scope_kind: _ScopeKind,
    ) -> None:
        """Analyze queued nested functions using merged def-time and final enclosing states."""

        for item in deferred:
            saved_aliases = dict(self._aliases)
            try:
                self._aliases = dict(item.saved_aliases)
                merged_env: dict[str, _AbstractValue] = {}
                for key in item.def_state.env.keys() | enclosing_final.env.keys():
                    if key in item.def_state.env and key in enclosing_final.env:
                        merged_env[key] = _join(item.def_state.env[key], enclosing_final.env[key])
                    elif key in enclosing_final.env:
                        merged_env[key] = enclosing_final.env[key]
                    else:
                        merged_env[key] = item.def_state.env[key]
                merged_bool: dict[str, int] = {}
                for key in item.def_state.bool_env.keys() | enclosing_final.bool_env.keys():
                    merged_bool[key] = item.def_state.bool_env.get(
                        key, _BOOL_NONE
                    ) | enclosing_final.bool_env.get(key, _BOOL_NONE)
                    if merged_bool[key] == _BOOL_NONE:
                        merged_bool[key] = _BOOL_UNKNOWN
                merged_dict: dict[str, int] = {}
                for key in (
                    item.def_state.dict_shell_env.keys() | enclosing_final.dict_shell_env.keys()
                ):
                    merged_dict[key] = item.def_state.dict_shell_env.get(
                        key, _BOOL_NONE
                    ) | enclosing_final.dict_shell_env.get(key, _BOOL_NONE)
                    if merged_dict[key] == _BOOL_NONE:
                        merged_dict[key] = _BOOL_UNKNOWN
                merged_state = _FlowState(
                    env=merged_env,
                    bool_env=merged_bool,
                    dict_shell_env=merged_dict,
                    callable_env=_merge_callable_maps(
                        item.def_state.callable_env, enclosing_final.callable_env
                    ),
                    alias_sets=_merge_alias_sets(
                        item.def_state.alias_sets, enclosing_final.alias_sets
                    ),
                )
                self._analyze_function(item.node, merged_state, item.qualname, scope_kind)
            finally:
                self._aliases = saved_aliases

    @staticmethod
    def _find_local_globals(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        """Collect direct ``global`` declarations in a function without crossing nested defs."""

        found: set[str] = set()
        stack: list[ast.AST] = list(node.body)
        while stack:
            current = stack.pop()
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(current, ast.Global):
                found.update(current.names)
                continue
            stack.extend(ast.iter_child_nodes(current))
        return found

    def _analyze_block(
        self,
        stmts: list[ast.stmt],
        initial_state: _FlowState,
        scope_prefix: str,
        scope_kind: _ScopeKind,
        lexical_state: _FlowState | None,
        deferred_closures: list[_DeferredClosure],
    ) -> _FlowState:
        """Run statement transfer sequentially over ``stmts``."""

        state = initial_state.copy()
        for stmt in stmts:
            state = self._exec_stmt(
                stmt,
                state,
                scope_prefix,
                scope_kind,
                lexical_state,
                deferred_closures,
            )
        return state

    def _bind_target(
        self,
        target: ast.AST,
        value: _AbstractValue,
        state: _FlowState,
        source_node: ast.AST | None = None,
        *,
        _depth: int = 0,
    ) -> None:
        """Assign abstract taint, bool, dict-shell, callable-alias, and container-alias state."""

        if _depth >= _MAX_EXPR_DEPTH:
            return
        if isinstance(target, ast.Name):
            name = target.id
            state.env[name] = value.with_step(name)
            if source_node is not None:
                if isinstance(source_node, ast.Name):
                    _link_alias(state, name, source_node.id)
                else:
                    _unlink_alias(state, name)
                state.bool_env[name] = _eval_bool_expr(source_node, state.bool_env)
                state.dict_shell_env[name] = _collect_dict_shell_from_expr(
                    source_node, state.bool_env, state.dict_shell_env
                )
                resolved_callable = _resolve_callable_expr(
                    source_node, self._aliases, state.callable_env
                )
                if resolved_callable:
                    state.callable_env[name] = resolved_callable
                else:
                    state.callable_env.pop(name, None)
            else:
                _unlink_alias(state, name)
                state.bool_env[name] = _BOOL_UNKNOWN
                state.dict_shell_env[name] = _BOOL_UNKNOWN
                state.callable_env.pop(name, None)
            return
        if isinstance(target, ast.Starred):
            self._bind_target(target.value, value.without_tag(), state, _depth=_depth + 1)
            return
        if isinstance(target, ast.Subscript):
            base = target.value
            if isinstance(base, ast.Name):
                _propagate_mutation(state, base.id, value.without_tag())
                if isinstance(target.slice, ast.Constant) and target.slice.value == "shell":
                    rhs_bool = (
                        _eval_bool_expr(source_node, state.bool_env)
                        if source_node is not None
                        else _BOOL_UNKNOWN
                    )
                    state.dict_shell_env[base.id] = (
                        state.dict_shell_env.get(base.id, _BOOL_NONE) | rhs_bool
                    )
                elif not (isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str)):
                    state.dict_shell_env[base.id] = (
                        state.dict_shell_env.get(base.id, _BOOL_NONE) | _BOOL_UNKNOWN
                    )
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            if (
                isinstance(source_node, (ast.Tuple, ast.List))
                and len(source_node.elts) == len(target.elts)
                and not any(isinstance(item, ast.Starred) for item in target.elts)
                and not any(isinstance(item, ast.Starred) for item in source_node.elts)
            ):
                for tgt_elt, src_elt in zip(target.elts, source_node.elts):
                    elt_val = self._eval_expr(src_elt, state, record_sinks=False, _depth=_depth + 1)
                    self._bind_target(tgt_elt, elt_val, state, src_elt, _depth=_depth + 1)
                return
            plain = value.without_tag()
            for elt in target.elts:
                self._bind_target(elt, plain, state, _depth=_depth + 1)
            return

    def _widen_loop_state(
        self,
        loop_state: _FlowState,
        next_state: _FlowState,
        assigned_names: set[str],
    ) -> _FlowState:
        """Widen non-converged loop targets to ``_UNKNOWN`` (preserving ``TAINTED``)."""

        widened = next_state.copy()
        for name in assigned_names:
            if name in widened.env:
                widened.env[name] = _join(widened.env[name], _UNKNOWN)
            else:
                widened.env[name] = _UNKNOWN
            if name in widened.bool_env:
                widened.bool_env[name] = widened.bool_env[name] | _BOOL_UNKNOWN
            if name in widened.dict_shell_env:
                widened.dict_shell_env[name] = widened.dict_shell_env[name] | _BOOL_UNKNOWN
        for key in loop_state.env.keys() | next_state.env.keys():
            if loop_state.env.get(key) != next_state.env.get(key):
                widened.env[key] = _join(next_state.env.get(key, _UNKNOWN), _UNKNOWN)
        return widened

    def _exec_stmt(
        self,
        stmt: ast.stmt,
        state: _FlowState,
        scope_prefix: str,
        scope_kind: _ScopeKind,
        lexical_state: _FlowState | None,
        deferred_closures: list[_DeferredClosure],
    ) -> _FlowState:
        """Apply the abstract transfer function for one AST statement."""

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child_name = f"{scope_prefix}.{stmt.name}" if scope_prefix else stmt.name
            for deco in stmt.decorator_list:
                self._eval_expr(deco, state, record_sinks=True, _depth=0)
            for default in stmt.args.defaults:
                self._eval_expr(default, state, record_sinks=True, _depth=0)
            for default in stmt.args.kw_defaults:
                if default is not None:
                    self._eval_expr(default, state, record_sinks=True, _depth=0)
            if scope_kind == "class":
                # Methods inside a class see enclosing lexical scope (never class-body locals).
                if lexical_state is not None:
                    self._analyze_function(stmt, lexical_state, child_name, "nested_func")
                else:
                    self._analyze_function(stmt, _FlowState(), child_name, "class_method")
            elif scope_kind in ("func", "class_method", "nested_func"):
                deferred_closures.append(
                    _DeferredClosure(
                        node=stmt,
                        qualname=child_name,
                        def_state=state.copy(),
                        saved_aliases=dict(self._aliases),
                    )
                )
            else:
                self._analyze_function(stmt, state, child_name, "func")
            state.env[stmt.name] = _UNKNOWN
            state.callable_env.pop(stmt.name, None)
            _unlink_alias(state, stmt.name)
            return state

        if isinstance(stmt, ast.ClassDef):
            child_name = f"{scope_prefix}.{stmt.name}" if scope_prefix else stmt.name
            for base in stmt.bases:
                self._eval_expr(base, state, record_sinks=True, _depth=0)
            for kw in stmt.keywords:
                self._eval_expr(kw.value, state, record_sinks=True, _depth=0)
            for deco in stmt.decorator_list:
                self._eval_expr(deco, state, record_sinks=True, _depth=0)
            # Only classes nested inside a function capture a lexical closure environment;
            # top-level classes never pass lowercase module globals into their methods.
            class_lexical = (
                state.copy() if scope_kind in ("func", "class_method", "nested_func") else None
            )
            class_deferred: list[_DeferredClosure] = []
            class_state = self._analyze_block(
                stmt.body,
                state.copy(),
                scope_prefix=child_name,
                scope_kind="class",
                lexical_state=class_lexical,
                deferred_closures=class_deferred,
            )
            self._record_scope_state(child_name, class_state)
            state.env[stmt.name] = _UNKNOWN
            state.callable_env.pop(stmt.name, None)
            _unlink_alias(state, stmt.name)
            return state

        if isinstance(stmt, ast.Assign):
            value = self._eval_expr(stmt.value, state, record_sinks=True, _depth=0)
            for target in stmt.targets:
                self._bind_target(target, value, state, stmt.value)
            return state

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                value = self._eval_expr(stmt.value, state, record_sinks=True, _depth=0)
                self._bind_target(stmt.target, value, state, stmt.value)
            return state

        if isinstance(stmt, ast.AugAssign):
            rhs = self._eval_expr(stmt.value, state, record_sinks=True, _depth=0)
            if isinstance(stmt.target, ast.Name):
                lhs = state.env.get(stmt.target.id, _UNKNOWN)
                state.env[stmt.target.id] = _join(lhs, rhs).without_tag().with_step(stmt.target.id)
                state.bool_env[stmt.target.id] = _BOOL_UNKNOWN
                state.callable_env.pop(stmt.target.id, None)
            elif isinstance(stmt.target, ast.Subscript) and isinstance(stmt.target.value, ast.Name):
                _propagate_mutation(state, stmt.target.value.id, rhs.without_tag())
            return state

        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    state.env.pop(target.id, None)
                    state.bool_env.pop(target.id, None)
                    state.dict_shell_env.pop(target.id, None)
                    state.callable_env.pop(target.id, None)
                    _unlink_alias(state, target.id)
                elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    if isinstance(target.slice, ast.Constant) and target.slice.value == "shell":
                        state.dict_shell_env[target.value.id] = _BOOL_UNKNOWN
            return state

        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, state, record_sinks=True, _depth=0)
            return state

        if isinstance(stmt, (ast.Return, ast.Raise, ast.Assert)):
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                self._eval_expr(stmt.value, state, record_sinks=True, _depth=0)
            elif isinstance(stmt, ast.Raise):
                if stmt.exc is not None:
                    self._eval_expr(stmt.exc, state, record_sinks=True, _depth=0)
                if stmt.cause is not None:
                    self._eval_expr(stmt.cause, state, record_sinks=True, _depth=0)
            elif isinstance(stmt, ast.Assert):
                self._eval_expr(stmt.test, state, record_sinks=True, _depth=0)
                if stmt.msg is not None:
                    self._eval_expr(stmt.msg, state, record_sinks=True, _depth=0)
            return state

        if isinstance(stmt, ast.If):
            self._eval_expr(stmt.test, state, record_sinks=True, _depth=0)
            if_state = self._analyze_block(
                stmt.body, state.copy(), scope_prefix, scope_kind, lexical_state, deferred_closures
            )
            else_state = self._analyze_block(
                stmt.orelse, state.copy(), scope_prefix, scope_kind, lexical_state, deferred_closures
            )
            return _merge_states(if_state, else_state)

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            iter_val = self._eval_expr(stmt.iter, state, record_sinks=True, _depth=0)
            loop_state = state.copy()
            converged = False
            next_state = loop_state
            for _ in range(self._max_iters):
                body_state = loop_state.copy()
                self._bind_target(stmt.target, iter_val.without_tag(), body_state)
                body_state = self._analyze_block(
                    stmt.body, body_state, scope_prefix, scope_kind, lexical_state, deferred_closures
                )
                next_state = _merge_states(loop_state, body_state)
                if _state_equals(loop_state, next_state):
                    converged = True
                    break
                loop_state = next_state
            if not converged:
                assigned = _collect_assigned_names(stmt.body) | _collect_store_del_names(stmt.target)
                loop_state = self._widen_loop_state(loop_state, next_state, assigned)
            if stmt.orelse:
                else_state = self._analyze_block(
                    stmt.orelse,
                    loop_state.copy(),
                    scope_prefix,
                    scope_kind,
                    lexical_state,
                    deferred_closures,
                )
                loop_state = _merge_states(loop_state, else_state)
            return loop_state

        if isinstance(stmt, ast.While):
            loop_state = state.copy()
            converged = False
            next_state = loop_state
            for _ in range(self._max_iters):
                self._eval_expr(stmt.test, loop_state, record_sinks=True, _depth=0)
                body_state = self._analyze_block(
                    stmt.body,
                    loop_state.copy(),
                    scope_prefix,
                    scope_kind,
                    lexical_state,
                    deferred_closures,
                )
                next_state = _merge_states(loop_state, body_state)
                if _state_equals(loop_state, next_state):
                    converged = True
                    break
                loop_state = next_state
            if not converged:
                assigned = _collect_assigned_names(stmt.body)
                loop_state = self._widen_loop_state(loop_state, next_state, assigned)
            if stmt.orelse:
                else_state = self._analyze_block(
                    stmt.orelse,
                    loop_state.copy(),
                    scope_prefix,
                    scope_kind,
                    lexical_state,
                    deferred_closures,
                )
                loop_state = _merge_states(loop_state, else_state)
            return loop_state

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            with_state = state.copy()
            for item in stmt.items:
                ctx_val = self._eval_expr(item.context_expr, with_state, record_sinks=True, _depth=0)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, ctx_val, with_state)
            return self._analyze_block(
                stmt.body, with_state, scope_prefix, scope_kind, lexical_state, deferred_closures
            )

        if isinstance(stmt, (ast.Try, ast.TryStar)):
            entry_state = state.copy()
            try_state = self._analyze_block(
                stmt.body,
                entry_state.copy(),
                scope_prefix,
                scope_kind,
                lexical_state,
                deferred_closures,
            )
            branch_states: list[_FlowState] = [try_state]
            handler_entry = _merge_states(entry_state, try_state)
            for handler in stmt.handlers:
                h_state = handler_entry.copy()
                if handler.name:
                    h_state.env[handler.name] = _UNKNOWN
                    h_state.bool_env[handler.name] = _BOOL_UNKNOWN
                    h_state.dict_shell_env[handler.name] = _BOOL_UNKNOWN
                    h_state.callable_env.pop(handler.name, None)
                    _unlink_alias(h_state, handler.name)
                branch_states.append(
                    self._analyze_block(
                        handler.body,
                        h_state,
                        scope_prefix,
                        scope_kind,
                        lexical_state,
                        deferred_closures,
                    )
                )
            if stmt.orelse:
                branch_states.append(
                    self._analyze_block(
                        stmt.orelse,
                        try_state.copy(),
                        scope_prefix,
                        scope_kind,
                        lexical_state,
                        deferred_closures,
                    )
                )
            merged = _merge_many_states(branch_states)
            if stmt.finalbody:
                merged = self._analyze_block(
                    stmt.finalbody,
                    merged,
                    scope_prefix,
                    scope_kind,
                    lexical_state,
                    deferred_closures,
                )
            return merged

        if isinstance(stmt, ast.Match):
            self._eval_expr(stmt.subject, state, record_sinks=True, _depth=0)
            branch_states = [state.copy()]
            for case in stmt.cases:
                c_state = state.copy()
                self._bind_match_pattern(case.pattern, c_state)
                if case.guard is not None:
                    self._eval_expr(case.guard, c_state, record_sinks=True, _depth=0)
                branch_states.append(
                    self._analyze_block(
                        case.body,
                        c_state,
                        scope_prefix,
                        scope_kind,
                        lexical_state,
                        deferred_closures,
                    )
                )
            return _merge_many_states(branch_states)

        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    self._aliases[bound] = alias.name if alias.asname else bound
            elif stmt.module is not None and not stmt.level:
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    self._aliases[alias.asname or alias.name] = f"{stmt.module}.{alias.name}"
            return state

        return state

    def _bind_match_pattern(self, pattern: ast.pattern, state: _FlowState) -> None:
        """Bind variables captured by a structural ``match`` pattern to ``UNKNOWN``."""

        for child in ast.walk(pattern):
            name: str | None = None
            if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                name = child.name
            elif isinstance(child, ast.MatchMapping) and child.rest:
                name = child.rest
            if name:
                state.env[name] = _UNKNOWN
                state.bool_env[name] = _BOOL_UNKNOWN
                state.dict_shell_env[name] = _BOOL_UNKNOWN
                state.callable_env.pop(name, None)
                _unlink_alias(state, name)

    def _record_call_snapshot(
        self,
        call: ast.Call,
        arg_vals: tuple[_AbstractValue, ...],
        kw_vals: tuple[tuple[str, _AbstractValue], ...],
        *,
        has_starred_args: bool,
        has_kwargs_unpack: bool,
        shell_flag: ShellFlagState,
        resolved_callee: str,
    ) -> None:
        """Record or monotonically merge evaluated operands for a sink call node."""

        all_vals = list(arg_vals) + [val for _, val in kw_vals]
        snapshot = _CallSnapshot(
            args=arg_vals,
            keywords=kw_vals,
            combined_arg=_join_all(all_vals),
            has_starred_args=has_starred_args,
            has_kwargs_unpack=has_kwargs_unpack,
            shell_flag=shell_flag,
            resolved_callee=resolved_callee,
        )
        prev = self._call_snapshots.get(id(call))
        self._call_snapshots[id(call)] = (
            snapshot if prev is None else _merge_snapshots(prev, snapshot)
        )

    def _eval_comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp,
        state: _FlowState,
        record_sinks: bool,
        _depth: int,
    ) -> tuple[_FlowState, _AbstractValue]:
        """Evaluate a comprehension and propagate PEP 572 walrus targets back to ``state``."""

        comp_state = state.copy()
        for gen in node.generators:
            iter_val = self._eval_expr(gen.iter, comp_state, record_sinks=record_sinks, _depth=_depth + 1)
            self._bind_target(gen.target, iter_val.without_tag(), comp_state, _depth=_depth + 1)
            for if_clause in gen.ifs:
                self._eval_expr(if_clause, comp_state, record_sinks=record_sinks, _depth=_depth + 1)
        if isinstance(node, ast.DictComp):
            key_val = self._eval_expr(node.key, comp_state, record_sinks=record_sinks, _depth=_depth + 1)
            val_val = self._eval_expr(node.value, comp_state, record_sinks=record_sinks, _depth=_depth + 1)
            result = _join(key_val, val_val).without_tag()
        else:
            result = self._eval_expr(node.elt, comp_state, record_sinks=record_sinks, _depth=_depth + 1).without_tag()

        # PEP 572: NamedExpr targets inside comprehensions leak into the enclosing scope.
        for walrus_name in _collect_comp_walrus_targets(node):
            if walrus_name in comp_state.env:
                prev = state.env.get(walrus_name)
                bound = (
                    comp_state.env[walrus_name]
                    if prev is None
                    else _join(prev, comp_state.env[walrus_name])
                )
                state.env[walrus_name] = bound.with_step(walrus_name)
            if walrus_name in comp_state.bool_env:
                state.bool_env[walrus_name] = (
                    state.bool_env.get(walrus_name, _BOOL_NONE) | comp_state.bool_env[walrus_name]
                )
            if walrus_name in comp_state.dict_shell_env:
                state.dict_shell_env[walrus_name] = (
                    state.dict_shell_env.get(walrus_name, _BOOL_NONE)
                    | comp_state.dict_shell_env[walrus_name]
                )
            if walrus_name in comp_state.callable_env:
                state.callable_env[walrus_name] = comp_state.callable_env[walrus_name]
        return comp_state, result

    def _eval_expr(
        self,
        node: ast.AST,
        state: _FlowState,
        *,
        record_sinks: bool,
        _depth: int = 0,
    ) -> _AbstractValue:
        """Evaluate an expression node over the 3-state taint lattice with depth guard."""

        if _depth >= _MAX_EXPR_DEPTH:
            return _UNKNOWN

        if isinstance(node, ast.Constant):
            return _CLEAN

        if isinstance(node, ast.Name):
            return self._lookup_name(node.id, state.env)

        if isinstance(node, ast.Attribute):
            dotted = _dotted(node)
            resolved = _resolve(dotted, self._aliases) if dotted else ""
            if resolved in _TAINT_ATTRS:
                return _tainted(node.lineno, resolved)
            if resolved in _CLEAN_ATTRS:
                return _CLEAN
            receiver = self._eval_expr(node.value, state, record_sinks=record_sinks, _depth=_depth + 1)
            if receiver.level is TaintLevel.TAINTED and node.attr in _TAINTED_RESPONSE_ATTRS:
                return receiver.without_tag()
            if receiver.level is TaintLevel.CLEAN and node.attr in _SAFE_PURE_PATH_ATTRS:
                return _CLEAN
            return _UNKNOWN

        if isinstance(node, ast.JoinedStr):
            parts: list[_AbstractValue] = []
            for item in node.values:
                if isinstance(item, ast.FormattedValue):
                    parts.append(
                        self._eval_expr(item.value, state, record_sinks=record_sinks, _depth=_depth + 1)
                    )
                    if item.format_spec is not None:
                        parts.append(
                            self._eval_expr(
                                item.format_spec, state, record_sinks=record_sinks, _depth=_depth + 1
                            )
                        )
            return _join_all(parts).without_tag()

        if isinstance(node, ast.FormattedValue):
            parts = [
                self._eval_expr(node.value, state, record_sinks=record_sinks, _depth=_depth + 1)
            ]
            if node.format_spec is not None:
                parts.append(
                    self._eval_expr(
                        node.format_spec, state, record_sinks=record_sinks, _depth=_depth + 1
                    )
                )
            return _join_all(parts).without_tag()

        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            items = node.elts[:_MAX_COLLECTION_ITEMS]
            vals = [
                self._eval_expr(item, state, record_sinks=record_sinks, _depth=_depth + 1)
                for item in items
            ]
            if len(node.elts) > _MAX_COLLECTION_ITEMS:
                vals.append(_UNKNOWN)
            return _join_all(vals).without_tag()

        if isinstance(node, ast.Dict):
            vals: list[_AbstractValue] = []
            for key, val in zip(node.keys[:_MAX_COLLECTION_ITEMS], node.values[:_MAX_COLLECTION_ITEMS]):
                if key is not None:
                    vals.append(
                        self._eval_expr(key, state, record_sinks=record_sinks, _depth=_depth + 1)
                    )
                vals.append(
                    self._eval_expr(val, state, record_sinks=record_sinks, _depth=_depth + 1)
                )
            if len(node.values) > _MAX_COLLECTION_ITEMS:
                vals.append(_UNKNOWN)
            return _join_all(vals).without_tag()

        if isinstance(node, ast.BinOp):
            left = self._eval_expr(node.left, state, record_sinks=record_sinks, _depth=_depth + 1)
            right = self._eval_expr(node.right, state, record_sinks=record_sinks, _depth=_depth + 1)
            return _join(left, right).without_tag()

        if isinstance(node, ast.UnaryOp):
            return self._eval_expr(
                node.operand, state, record_sinks=record_sinks, _depth=_depth + 1
            ).without_tag()

        if isinstance(node, ast.BoolOp):
            vals = [
                self._eval_expr(val, state, record_sinks=record_sinks, _depth=_depth + 1)
                for val in node.values
            ]
            return _join_all(vals).without_tag()

        if isinstance(node, ast.Compare):
            vals = [self._eval_expr(node.left, state, record_sinks=record_sinks, _depth=_depth + 1)]
            vals.extend(
                self._eval_expr(comp, state, record_sinks=record_sinks, _depth=_depth + 1)
                for comp in node.comparators
            )
            return _join_all(vals).without_tag()

        if isinstance(node, ast.IfExp):
            self._eval_expr(node.test, state, record_sinks=record_sinks, _depth=_depth + 1)
            body_val = self._eval_expr(node.body, state, record_sinks=record_sinks, _depth=_depth + 1)
            else_val = self._eval_expr(node.orelse, state, record_sinks=record_sinks, _depth=_depth + 1)
            return _join(body_val, else_val)

        if isinstance(node, ast.Subscript):
            base = self._eval_expr(node.value, state, record_sinks=record_sinks, _depth=_depth + 1)
            self._eval_expr(node.slice, state, record_sinks=record_sinks, _depth=_depth + 1)
            return base.without_tag()

        if isinstance(node, ast.Slice):
            parts = []
            for item in (node.lower, node.upper, node.step):
                if item is not None:
                    parts.append(
                        self._eval_expr(item, state, record_sinks=record_sinks, _depth=_depth + 1)
                    )
            return _join_all(parts).without_tag()

        if isinstance(node, ast.Starred):
            return self._eval_expr(
                node.value, state, record_sinks=record_sinks, _depth=_depth + 1
            ).without_tag()

        if isinstance(node, ast.NamedExpr):
            value = self._eval_expr(node.value, state, record_sinks=record_sinks, _depth=_depth + 1)
            if isinstance(node.target, ast.Name):
                name = node.target.id
                prev = state.env.get(name)
                bound = value if prev is None else _join(prev, value)
                state.env[name] = bound.with_step(name)
                if isinstance(node.value, ast.Name):
                    _link_alias(state, name, node.value.id)
                else:
                    _unlink_alias(state, name)
                state.bool_env[name] = _eval_bool_expr(node.value, state.bool_env)
                state.dict_shell_env[name] = _collect_dict_shell_from_expr(
                    node.value, state.bool_env, state.dict_shell_env
                )
                resolved_callable = _resolve_callable_expr(
                    node.value, self._aliases, state.callable_env
                )
                if resolved_callable:
                    state.callable_env[name] = resolved_callable
                else:
                    state.callable_env.pop(name, None)
                return state.env[name]
            return value

        if isinstance(node, ast.Await):
            return self._eval_expr(node.value, state, record_sinks=record_sinks, _depth=_depth + 1)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            _comp_state, result = self._eval_comprehension(node, state, record_sinks, _depth)
            return result

        if isinstance(node, ast.Lambda):
            for default in node.args.defaults:
                self._eval_expr(default, state, record_sinks=record_sinks, _depth=_depth + 1)
            for default in node.args.kw_defaults:
                if default is not None:
                    self._eval_expr(default, state, record_sinks=record_sinks, _depth=_depth + 1)
            lam_state = state.copy()
            for param in _extract_param_names(node.args):
                lam_state.env[param] = _UNKNOWN
                lam_state.bool_env[param] = _BOOL_UNKNOWN
                lam_state.dict_shell_env[param] = _BOOL_UNKNOWN
                lam_state.callable_env.pop(param, None)
                _unlink_alias(lam_state, param)
            self._eval_expr(node.body, lam_state, record_sinks=record_sinks, _depth=_depth + 1)
            return _UNKNOWN

        if isinstance(node, ast.Call):
            return self._eval_call(node, state, record_sinks=record_sinks, _depth=_depth + 1)

        return _UNKNOWN

    def _eval_call(
        self,
        call: ast.Call,
        state: _FlowState,
        *,
        record_sinks: bool,
        _depth: int = 0,
    ) -> _AbstractValue:
        """Evaluate a call expression, handle container mutators, aliases, and snapshot sinks."""

        if _depth >= _MAX_EXPR_DEPTH:
            return _UNKNOWN
        dotted = _dotted(call.func)
        resolved = _resolve(dotted, self._aliases) if dotted else ""
        effective_callee = resolved
        if not _is_sink_name(effective_callee):
            aliased = _resolve_callable_expr(call.func, self._aliases, state.callable_env)
            if aliased:
                effective_callee = aliased
        # Ensure dynamic callee expressions (e.g., getattr(...)(...)) are walked for nested sinks.
        if not dotted and isinstance(call.func, ast.Call):
            self._eval_expr(call.func, state, record_sinks=record_sinks, _depth=_depth + 1)

        has_starred_args = any(isinstance(arg, ast.Starred) for arg in call.args)
        has_kwargs_unpack = any(kw.arg is None for kw in call.keywords)
        arg_vals = tuple(
            self._eval_expr(arg, state, record_sinks=record_sinks, _depth=_depth + 1)
            for arg in call.args
        )
        kw_vals = tuple(
            (
                kw.arg or "**kwargs",
                self._eval_expr(kw.value, state, record_sinks=record_sinks, _depth=_depth + 1),
            )
            for kw in call.keywords
        )

        if record_sinks and (
            _is_sink_name(effective_callee) or _is_sink_call(call, self._aliases)
        ):
            shell_flag: ShellFlagState = (
                _evaluate_shell_flag(call, state.bool_env, state.dict_shell_env)
                if effective_callee in _SUBPROCESS_CALLS
                else "absent"
            )
            self._record_call_snapshot(
                call,
                arg_vals,
                kw_vals,
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
                shell_flag=shell_flag,
                resolved_callee=effective_callee,
            )

        all_arg_vals = list(arg_vals) + [val for _, val in kw_vals]

        # Track unbound mutator calls (such as list.append(cmd, x) and dict.update(d, k=x))
        # before bound-method matching so the class name itself is never treated as a variable.
        if resolved in _UNBOUND_MUTATORS and call.args and isinstance(call.args[0], ast.Name):
            target_name = call.args[0].id
            mutated_vals = list(arg_vals[1:]) + [val for _, val in kw_vals]
            _propagate_mutation(state, target_name, _join_all(mutated_vals))
            if resolved == "dict.update":
                dict_delta = _BOOL_NONE
                if len(call.args) >= 2:
                    dict_delta |= _collect_dict_shell_from_expr(
                        call.args[1], state.bool_env, state.dict_shell_env
                    )
                for kw in call.keywords:
                    if kw.arg is None:
                        dict_delta |= _collect_dict_shell_from_expr(
                            kw.value, state.bool_env, state.dict_shell_env
                        )
                    elif kw.arg == "shell":
                        dict_delta |= _eval_bool_expr(kw.value, state.bool_env)
                if dict_delta != _BOOL_NONE:
                    for member in state.alias_sets.get(target_name, frozenset({target_name})):
                        state.dict_shell_env[member] = (
                            state.dict_shell_env.get(member, _BOOL_NONE) | dict_delta
                        )
            return _UNKNOWN

        # Track in-place collection mutations such as cmd.append(x), buf.write(x), or d.update(src).
        if isinstance(call.func, ast.Attribute) and call.func.attr in _MUTATOR_METHODS:
            if isinstance(call.func.value, ast.Name) and resolved not in _TAINT_SOURCE_CALLS:
                target_name = call.func.value.id
                _propagate_mutation(state, target_name, _join_all(all_arg_vals))
                if call.func.attr in {"update", "setdefault"}:
                    dict_delta = _BOOL_NONE
                    if call.func.attr == "update":
                        if call.args:
                            dict_delta |= _collect_dict_shell_from_expr(
                                call.args[0], state.bool_env, state.dict_shell_env
                            )
                        for kw in call.keywords:
                            if kw.arg is None:
                                dict_delta |= _collect_dict_shell_from_expr(
                                    kw.value, state.bool_env, state.dict_shell_env
                                )
                            elif kw.arg == "shell":
                                dict_delta |= _eval_bool_expr(kw.value, state.bool_env)
                    elif call.args and isinstance(call.args[0], ast.Constant) and call.args[0].value == "shell":
                        val_node = call.args[1] if len(call.args) >= 2 else ast.Constant(None)
                        dict_delta |= _eval_bool_expr(val_node, state.bool_env)
                    if dict_delta != _BOOL_NONE:
                        for member in state.alias_sets.get(target_name, frozenset({target_name})):
                            state.dict_shell_env[member] = (
                                state.dict_shell_env.get(member, _BOOL_NONE) | dict_delta
                            )
                return _UNKNOWN

        # Exact taint sources take precedence over pure-method heuristics (e.g. os.environ.get).
        if resolved in _TAINT_SOURCE_CALLS or any(
            resolved.startswith(prefix + ".") for prefix in _TAINT_SOURCE_ROOTS
        ):
            return _tainted(call.lineno, resolved or dotted or "source")

        # Safe round-trip serialization proof tags for pickle/marshal literals.
        if resolved in {"pickle.dumps", "_pickle.dumps"}:
            payload = _extract_kw_or_pos(
                arg_vals,
                kw_vals,
                0,
                "obj",
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
            )
            if payload.level is TaintLevel.CLEAN:
                return _AbstractValue(TaintLevel.CLEAN, None, "pickle")
            if payload.level is TaintLevel.TAINTED:
                return payload.with_step(resolved)
            return _UNKNOWN

        if resolved == "marshal.dumps":
            payload = _extract_kw_or_pos(
                arg_vals,
                kw_vals,
                0,
                "value",
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
            )
            if payload.level is TaintLevel.CLEAN:
                return _AbstractValue(TaintLevel.CLEAN, None, "marshal")
            if payload.level is TaintLevel.TAINTED:
                return payload.with_step(resolved)
            return _UNKNOWN

        if resolved in _PICKLE_BYTES_LOADS:
            payload = _extract_kw_or_pos(
                arg_vals,
                kw_vals,
                0,
                "data",
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
            )
            if payload.level is TaintLevel.CLEAN and payload.safe_serialization == "pickle":
                return _CLEAN
            if payload.level is TaintLevel.TAINTED:
                return payload.with_step(resolved)
            return _UNKNOWN

        if resolved in _MARSHAL_BYTES_LOADS:
            payload = _extract_kw_or_pos(
                arg_vals,
                kw_vals,
                0,
                "bytes",
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
            )
            if payload.level is TaintLevel.CLEAN and payload.safe_serialization == "marshal":
                return _CLEAN

        if resolved in _DECODER_CALLS:
            combined = _join_all(all_arg_vals)
            if combined.level is TaintLevel.TAINTED:
                return combined.with_step(resolved)
            if combined.level is TaintLevel.UNKNOWN:
                return _tainted(call.lineno, resolved)
            # Decoded literals (e.g. base64.b64decode("...")) stay UNKNOWN so exec/eval review fires.
            return _UNKNOWN

        if effective_callee in _COMPILE_CALLS:
            source_val = _extract_kw_or_pos(
                arg_vals,
                kw_vals,
                0,
                "source",
                has_starred_args=has_starred_args,
                has_kwargs_unpack=has_kwargs_unpack,
            )
            if source_val.level is TaintLevel.CLEAN:
                return _CLEAN
            if source_val.level is TaintLevel.TAINTED:
                return source_val.with_step(effective_callee)
            return _UNKNOWN

        if resolved in _MEMORY_BUFFER_CTORS:
            combined = _join_all(all_arg_vals)
            return _CLEAN if combined.level is TaintLevel.CLEAN else combined.without_tag()

        if resolved in _SAFE_PURE_CALLS:
            return _join_all(all_arg_vals).without_tag()

        if isinstance(call.func, ast.Attribute):
            attr = call.func.attr
            if attr in _TAINT_METHOD_NAMES:
                # An inline io.StringIO/io.BytesIO over a literal stays CLEAN; all other streams taint.
                if (
                    attr != "open"
                    and isinstance(call.func.value, ast.Call)
                    and _resolve(_dotted(call.func.value.func), self._aliases)
                    in _MEMORY_BUFFER_CTORS
                ):
                    inner = self._eval_expr(
                        call.func.value, state, record_sinks=False, _depth=_depth + 1
                    )
                    if inner.level is TaintLevel.CLEAN:
                        return _CLEAN
                return _tainted(call.lineno, dotted or f".{attr}()")
            if attr == "getvalue" and isinstance(call.func.value, ast.Name):
                receiver = state.env.get(call.func.value.id, _UNKNOWN)
                if receiver.level is TaintLevel.CLEAN:
                    return _CLEAN
                if receiver.level is TaintLevel.TAINTED:
                    return receiver.without_tag()
                return _UNKNOWN
            if attr in _SAFE_PURE_METHODS:
                receiver = self._eval_expr(
                    call.func.value, state, record_sinks=record_sinks, _depth=_depth + 1
                )
                return _join(receiver, _join_all(all_arg_vals)).without_tag()

        return _UNKNOWN


def _extract_kw_or_pos(
    arg_vals: tuple[_AbstractValue, ...],
    kw_vals: tuple[tuple[str, _AbstractValue], ...],
    pos_index: int,
    kw_name: str,
    *,
    has_starred_args: bool = False,
    has_kwargs_unpack: bool = False,
) -> _AbstractValue:
    """Resolve a sink operand conservatively across ``*args`` and ``**kwargs`` unpacking."""

    candidates: list[_AbstractValue] = []
    if has_starred_args:
        # Starred unpacking can shift every positional index, so join all positional arguments.
        candidates.extend(arg_vals)
        for name, val in kw_vals:
            if name == kw_name:
                candidates.append(val)
    elif pos_index < len(arg_vals):
        candidates.append(arg_vals[pos_index])
    else:
        for name, val in kw_vals:
            if name == kw_name:
                candidates.append(val)
                break

    if has_kwargs_unpack:
        for name, val in kw_vals:
            if name == "**kwargs":
                candidates.append(val)

    return _join_all(candidates) if candidates else _UNKNOWN


def analyze_tree(
    tree: ast.AST,
    *,
    aliases: Mapping[str, str] | None = None,
    max_iters: int = DEFAULT_MAX_ITERS,
) -> FunctionTaintMap:
    """Run bounded intra-procedural lattice taint analysis on a parsed AST.

    Parameters:
        tree: Parsed Python module or AST node.
        aliases: Optional pre-collected import alias map. When omitted, aliases
            are collected directly from ``tree``.
        max_iters: Positive maximum fixed-point iteration bound per loop/scope.

    Returns:
        A :class:`FunctionTaintMap` carrying per-scope converged lattice states
        and flow-sensitive sink snapshots.

    Raises:
        ValueError: When ``max_iters`` is not a positive integer.
    """

    if isinstance(max_iters, bool) or not isinstance(max_iters, int) or max_iters < 1:
        raise ValueError("max_iters must be a positive integer")
    alias_map = _collect_import_aliases(tree) if aliases is None else aliases
    return _ScopeAnalyzer(alias_map, max_iters).run(tree)


def _snapshot_for_call(
    call_node: ast.Call,
    aliases: Mapping[str, str],
    taint_map: FunctionTaintMap,
    enclosing_func: str | None,
) -> _CallSnapshot:
    """Return the recorded snapshot for ``call_node``, or evaluate it on demand."""

    cached = taint_map._call_snapshots.get(id(call_node))
    if cached is not None:
        return cached
    analyzer = _ScopeAnalyzer(aliases, taint_map.max_iters)
    analyzer._module_constants = {name: _CLEAN for name in taint_map.module_constants}
    scope_key = enclosing_func or ""
    state = _FlowState(
        env=dict(taint_map._scope_envs.get(scope_key, {})),
        bool_env=dict(taint_map._scope_bool_envs.get(scope_key, {})),
        dict_shell_env=dict(taint_map._scope_dict_shell_envs.get(scope_key, {})),
        callable_env=dict(taint_map._scope_callable_envs.get(scope_key, {})),
    )
    has_starred_args = any(isinstance(arg, ast.Starred) for arg in call_node.args)
    has_kwargs_unpack = any(kw.arg is None for kw in call_node.keywords)
    arg_vals = tuple(
        analyzer._eval_expr(arg, state, record_sinks=False, _depth=0) for arg in call_node.args
    )
    kw_vals = tuple(
        (
            kw.arg or "**kwargs",
            analyzer._eval_expr(kw.value, state, record_sinks=False, _depth=0),
        )
        for kw in call_node.keywords
    )
    resolved = _resolve(_dotted(call_node.func), aliases)
    if not _is_sink_name(resolved):
        resolved = _resolve_callable_expr(call_node.func, aliases, state.callable_env)
    shell_flag: ShellFlagState = (
        _evaluate_shell_flag(call_node, state.bool_env, state.dict_shell_env)
        if resolved in _SUBPROCESS_CALLS
        else "absent"
    )
    all_vals = list(arg_vals) + [val for _, val in kw_vals]
    return _CallSnapshot(
        args=arg_vals,
        keywords=kw_vals,
        combined_arg=_join_all(all_vals),
        has_starred_args=has_starred_args,
        has_kwargs_unpack=has_kwargs_unpack,
        shell_flag=shell_flag,
        resolved_callee=resolved,
    )


def resolve_sink_name(
    call_node: ast.Call,
    aliases: Mapping[str, str],
    taint_map: FunctionTaintMap,
    *,
    enclosing_func: str | None = None,
) -> str:
    """Resolve a sink call name including local callable aliases and ``getattr(__builtins__, ...)``."""

    cached = taint_map._call_snapshots.get(id(call_node))
    if cached is not None and cached.resolved_callee:
        return cached.resolved_callee
    direct = _resolve(_dotted(call_node.func), aliases)
    if _is_sink_name(direct):
        return direct
    builtin_target = resolve_direct_sink_call(call_node, aliases)
    if builtin_target:
        return builtin_target
    scope_key = enclosing_func or ""
    callable_env = taint_map._scope_callable_envs.get(scope_key, {})
    return _resolve_callable_expr(call_node.func, aliases, callable_env)


def has_non_literal_shell_or_kwargs(
    call_node: ast.Call,
    aliases: Mapping[str, str],
    taint_map: FunctionTaintMap,
    *,
    enclosing_func: str | None = None,
) -> bool:
    """Return True when a call unpacks ``**kwargs`` or sets ``shell=`` to a non-literal falsy value."""

    snapshot = _snapshot_for_call(call_node, aliases, taint_map, enclosing_func)
    if snapshot.has_kwargs_unpack or snapshot.has_starred_args:
        return True
    return snapshot.shell_flag in ("true", "unknown")


def _confirmed_verdict(
    sink_name: str,
    sink_line: int,
    operand: _AbstractValue,
    default_reason: str,
) -> TaintVerdict:
    """Construct a ``CONFIRMED_RISK`` verdict, attaching lineage when tainted."""

    if operand.level is TaintLevel.TAINTED and operand.origin is not None:
        trace = operand.origin.format_trace(sink_name, sink_line)
        return TaintVerdict(
            confidence=CONFIDENCE_CONFIRMED,
            level=TaintLevel.TAINTED,
            reason=f"tainted data reaches {sink_name}",
            trace=trace,
            origin=operand.origin,
        )
    return TaintVerdict(
        confidence=CONFIDENCE_CONFIRMED,
        level=operand.level,
        reason=default_reason,
    )


def classify_sink_call(
    call_node: ast.Call,
    aliases: Mapping[str, str],
    taint_map: FunctionTaintMap,
    *,
    enclosing_func: str | None = None,
) -> TaintVerdict:
    """Classify one sink ``ast.Call`` node as ``SAFE``, ``REVIEW``, or ``CONFIRMED_RISK``.

    Parameters:
        call_node: The sink call node from the parsed AST.
        aliases: Import alias mapping for resolving the callee spelling.
        taint_map: Result returned by :func:`analyze_tree`.
        enclosing_func: Optional dotted qualname matching ``artifact_scan``'s
            ``symbol`` (``""`` or ``None`` for module level).

    Returns:
        A :class:`TaintVerdict` with confidence tier, taint level, rationale, and
        optional source-to-sink trace.
    """

    snapshot = _snapshot_for_call(call_node, aliases, taint_map, enclosing_func)
    name = snapshot.resolved_callee or _resolve(_dotted(call_node.func), aliases)
    if not _is_sink_name(name):
        name = resolve_sink_name(call_node, aliases, taint_map, enclosing_func=enclosing_func)
    sink_label = name or _dotted(call_node.func) or "sink"
    line_no = int(getattr(call_node, "lineno", 1) or 1)

    if name in _SUBPROCESS_CALLS:
        cmd = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            "args",
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        kw_map = dict(snapshot.keywords)
        env_risk_values = [
            kw_map[k] for k in _SUBPROCESS_ENV_KEYWORDS if k in kw_map
        ]
        env_risk = _join_all(env_risk_values) if env_risk_values else _CLEAN

        if snapshot.shell_flag == "true":
            operand = cmd if cmd.level is TaintLevel.TAINTED else _join(cmd, env_risk)
            return _confirmed_verdict(
                sink_label,
                line_no,
                operand,
                "shell=True enables command shell execution",
            )
        if cmd.level is TaintLevel.TAINTED:
            return _confirmed_verdict(
                sink_label,
                line_no,
                cmd,
                "tainted command passed to subprocess",
            )
        if env_risk.level is TaintLevel.TAINTED:
            return _confirmed_verdict(
                sink_label,
                line_no,
                env_risk,
                "tainted executable/env/cwd passed to subprocess",
            )
        if snapshot.has_kwargs_unpack:
            return TaintVerdict(
                CONFIDENCE_REVIEW,
                TaintLevel.UNKNOWN,
                "subprocess receives **kwargs unpacking",
            )
        if snapshot.shell_flag == "unknown":
            return TaintVerdict(
                CONFIDENCE_REVIEW,
                TaintLevel.UNKNOWN,
                "shell flag is non-literal",
            )
        if snapshot.has_starred_args:
            return TaintVerdict(
                CONFIDENCE_REVIEW,
                TaintLevel.UNKNOWN,
                "subprocess receives *args unpacking",
            )
        if env_risk.level is not TaintLevel.CLEAN:
            return TaintVerdict(
                CONFIDENCE_REVIEW,
                TaintLevel.UNKNOWN,
                "subprocess executable/env/cwd provenance is unknown",
            )
        if cmd.level is TaintLevel.CLEAN:
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "command is compile-time constant with shell=False",
            )
        return TaintVerdict(
            CONFIDENCE_REVIEW,
            TaintLevel.UNKNOWN,
            "command provenance is unknown (shell=False)",
        )

    if name in _IMPLICIT_SHELL_CALLS or name in _OS_SHELL_CALLS or name.startswith("os.exec"):
        cmd = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            "cmd",
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        return _confirmed_verdict(
            sink_label,
            line_no,
            cmd,
            f"{sink_label}() invokes the system shell or replaces the process image",
        )

    if name in _EVAL_CALLS or name in _COMPILE_CALLS:
        source_val = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            "source",
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        if source_val.level is TaintLevel.TAINTED:
            return _confirmed_verdict(
                sink_label,
                line_no,
                source_val,
                f"tainted data passed to {sink_label}()",
            )
        if source_val.level is TaintLevel.CLEAN and not snapshot.has_kwargs_unpack and not snapshot.has_starred_args:
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "code operand is compile-time constant",
            )
        return TaintVerdict(
            CONFIDENCE_REVIEW,
            TaintLevel.UNKNOWN,
            "code operand provenance is unknown",
        )

    if name in _FILE_DESERIALIZER_CALLS:
        if (
            name == "torch.load"
            and not snapshot.has_kwargs_unpack
            and not snapshot.has_starred_args
            and _keyword_flag(call_node, "weights_only", True)
        ):
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "torch.load uses weights_only=True",
            )
        path_val = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            "f" if name == "torch.load" else "filename",
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        return _confirmed_verdict(
            sink_label,
            line_no,
            path_val,
            f"{sink_label}() deserializes file content from disk without a safe gate",
        )

    if name in _STREAM_DESERIALIZER_CALLS:
        kw_name = "file" if name.endswith(".load") else "data"
        data_val = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            kw_name,
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        if (
            name in _PICKLE_BYTES_LOADS
            and not snapshot.has_kwargs_unpack
            and not snapshot.has_starred_args
            and data_val.level is TaintLevel.CLEAN
            and data_val.safe_serialization == "pickle"
        ):
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "round-trips pickle.dumps() of compile-time constant data",
            )
        if (
            name in _MARSHAL_BYTES_LOADS
            and not snapshot.has_kwargs_unpack
            and not snapshot.has_starred_args
            and data_val.level is TaintLevel.CLEAN
            and data_val.safe_serialization == "marshal"
        ):
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "round-trips marshal.dumps() of compile-time constant data",
            )
        if data_val.level is TaintLevel.TAINTED:
            return _confirmed_verdict(
                sink_label,
                line_no,
                data_val,
                f"tainted byte stream passed to {sink_label}()",
            )
        return TaintVerdict(
            CONFIDENCE_REVIEW,
            TaintLevel.UNKNOWN,
            "serialized stream provenance is unknown",
        )

    if name in _YAML_LOAD_CALLS:
        if (
            not snapshot.has_kwargs_unpack
            and not snapshot.has_starred_args
            and is_safe_yaml_loader(call_node, aliases)
        ):
            return TaintVerdict(
                CONFIDENCE_SAFE,
                TaintLevel.CLEAN,
                "yaml.load uses SafeLoader",
            )
        doc_val = _extract_kw_or_pos(
            snapshot.args,
            snapshot.keywords,
            0,
            "stream",
            has_starred_args=snapshot.has_starred_args,
            has_kwargs_unpack=snapshot.has_kwargs_unpack,
        )
        return _confirmed_verdict(
            sink_label,
            line_no,
            doc_val,
            "yaml.load() without verified SafeLoader/CSafeLoader can instantiate arbitrary Python objects",
        )

    if snapshot.combined_arg.level is TaintLevel.TAINTED:
        return _confirmed_verdict(
            sink_label,
            line_no,
            snapshot.combined_arg,
            f"tainted operand passed to {sink_label}()",
        )
    if (
        snapshot.combined_arg.level is TaintLevel.CLEAN
        and not snapshot.has_kwargs_unpack
        and not snapshot.has_starred_args
    ):
        return TaintVerdict(
            CONFIDENCE_SAFE,
            TaintLevel.CLEAN,
            "all operands are compile-time constants",
        )
    return TaintVerdict(
        CONFIDENCE_REVIEW,
        TaintLevel.UNKNOWN,
        "operand provenance is unknown",
    )


__all__ = [
    "CONFIDENCE_CONFIRMED",
    "CONFIDENCE_REVIEW",
    "CONFIDENCE_SAFE",
    "ConfidenceLabel",
    "DEFAULT_MAX_ITERS",
    "FunctionTaintMap",
    "TaintLevel",
    "TaintOrigin",
    "TaintVerdict",
    "analyze_tree",
    "classify_sink_call",
    "has_non_literal_shell_or_kwargs",
    "is_safe_yaml_loader",
    "resolve_direct_sink_call",
    "resolve_sink_name",
]
