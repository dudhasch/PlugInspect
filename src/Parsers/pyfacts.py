# PlugInspect: helper of the Python front end.
#
# Reads Python source from standard input, parses it with ast.parse and prints one JSON
# document with the facts (calls, strings, parse errors). The source is only ever parsed:
# it is never compiled to code, run or imported.
#
# Run as:  python -I -S pyfacts.py <credential path pattern>
# -I and -S keep the folder of the analysed files and the user's site-packages off sys.path,
# so a json.py or ast.py planted next to an analysed file is never imported.
#
# Works on Python 3.8 and later. Everything here treats the source as hostile: constants are
# folded only with size limits, and every limit that is hit is reported as an error entry.

import sys
import ast
import json
import re
import binascii
import base64
import builtins
import shlex
import string
import time
import warnings

MAX_CALLS = 20000
MAX_STRINGS = 50000
MAX_ERRORS = 50
MAX_FOLD = 1 << 20            # longest constant the folder builds
MAX_REPEAT = 4096             # longest text built by repetition ('ab' * n): padding, not content
MAX_OUTPUT_CHARS = 16 << 20   # literal text over all recorded call arguments
TEXT_MAX = 200
ARGTEXT_MAX = 2000
MESSAGE_MAX = 200
PATH_MAX = 1024               # longest path text tested against the credential pattern

EMPTY = frozenset()
DOWNLOAD = frozenset(['download'])
DECODE = frozenset(['decode'])
TOKEN = frozenset(['token'])
ENVALL = frozenset(['envall'])
CLIPBOARD = frozenset(['clipboard'])
NOFOLD = object()
PATH = 'pathlib.Path'

BUILTINS = frozenset(n for n in dir(builtins) if not n.startswith('__')) | frozenset(['__import__', '__builtins__'])

# Different spellings of one function get one name.
CANON = (
    ('six.moves.', ''),
    ('requests.api.', 'requests.'),
    ('requests.sessions.session', 'requests.session'),
    ('posixpath.', 'os.path.'),
    ('ntpath.', 'os.path.'),
    ('_pickle.', 'pickle.'),
    ('cpickle.', 'pickle.'),
    ('asyncio.subprocess.create_subprocess_', 'asyncio.create_subprocess_'),
    ('pathlib.pureposixpath', 'pathlib.path'),
    ('pathlib.purewindowspath', 'pathlib.path'),
    ('pathlib.purepath', 'pathlib.path'),
    ('pathlib.posixpath', 'pathlib.path'),
    ('pathlib.windowspath', 'pathlib.path'),
)

RE_PROC = re.compile(
    r'^(?:os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)'
    r'|subprocess\.(?:run|call|check_call|check_output|popen|getoutput|getstatusoutput)'
    r'|asyncio\.create_subprocess_(?:shell|exec)'
    r'|pty\.spawn)$')
# Calls whose result is what the started program printed.
OUTPUT_PROCS = frozenset([
    'os.popen', 'subprocess.run', 'subprocess.check_output', 'subprocess.popen', 'subprocess.getoutput',
    'subprocess.getstatusoutput', 'asyncio.create_subprocess_shell', 'asyncio.create_subprocess_exec'])

RE_DOWNLOAD = re.compile(
    r'^(?:urllib\.request\.(?:urlopen|urlretrieve)'
    r'|urllib2?\.(?:urlopen|urlretrieve)'
    r'|urllib\.request\.(?:openerdirector|urlopener|fancyurlopener)\.(?:open|retrieve)'
    r'|requests\.(?:session\.)?(?:get|post|put|patch|delete|head|options|request|send)'
    r'|httpx\.(?:(?:async)?client\.)?(?:get|post|put|patch|delete|head|options|request|stream|send)'
    r'|urllib3\.request'
    r'|urllib3\.(?:poolmanager|proxymanager|https?connectionpool)\.(?:request|urlopen|request_encode_url|request_encode_body)'
    r'|http\.client\.https?connection\.getresponse'
    r'|httplib\.https?connection\.getresponse'
    r'|aiohttp\.request'
    r'|aiohttp\.clientsession\.(?:get|post|put|patch|delete|head|options|request|ws_connect)'
    r'|socket\.socket\.(?:recv|recvfrom|recv_into|recvfrom_into|recvmsg|makefile)'
    r'|ssl\.sslsocket\.(?:recv|read)'
    r'|ftplib\.ftp(?:_tls)?\.(?:retrbinary|retrlines)'
    r')$')
# Methods on a value of unknown type that are telling enough when the module is imported.
DOWNLOAD_HINTS = {
    '.recv': ('socket', 'ssl', 'socketserver'),
    '.recvfrom': ('socket', 'ssl', 'socketserver'),
    '.recv_into': ('socket', 'ssl', 'socketserver'),
    '.getresponse': ('http', 'httplib'),
    '.retrbinary': ('ftplib',),
    '.retrlines': ('ftplib',),
}

RE_DECODE = re.compile(
    r'^(?:base64\.(?:b64decode|standard_b64decode|urlsafe_b64decode|b32decode|b32hexdecode|b16decode'
    r'|a85decode|b85decode|z85decode|decodebytes|decodestring)'
    r'|bytes\.fromhex|bytearray\.fromhex'
    r'|binascii\.(?:unhexlify|a2b_base64|a2b_hex|a2b_uu|a2b_qp)'
    r'|(?:zlib|gzip|bz2|lzma)\.decompress'
    r'|(?:marshal|pickle|dill|cloudpickle)\.loads?'
    r'|pickle\.unpickler\.load'
    r')$')
# Codec names that transform instead of naming a character set.
TRANSFORMS = frozenset([
    'rot13', 'rot_13', 'hex', 'base64', 'base_64', 'zlib', 'zip', 'bz2', 'uu', 'quopri', 'quotedprintable',
    'quoted_printable', 'unicode_escape', 'raw_unicode_escape', 'string_escape'])
TEXT_CODECS = frozenset(['utf_8', 'utf8', 'ascii', 'us_ascii', 'latin_1', 'latin1', 'iso_8859_1', 'iso8859_1'])
# Source encodings in which code reads the same as in UTF-8 (only non-ASCII text differs).
SOURCE_CODECS = TEXT_CODECS | frozenset(['utf_8_sig', 'iso_8859_15', 'iso8859_15', 'cp1252', 'windows_1252'])
ROT13 = str.maketrans(
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
    'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm')

RE_TOKEN = re.compile(
    r'^(?:azure\.identity(?:\.aio)?\.\w+\.get_token(?:_info)?'
    r'|msal\.\w+\.acquire_token\w*'
    r'|keyring\.(?:get_password|get_credential)'
    r')$')
RE_CLIPBOARD = re.compile(
    r'^(?:pyperclip\.(?:paste|waitforpaste|waitfornewpaste)'
    r'|clipboard\.paste'
    r'|tkinter\.tk\.(?:clipboard_get|selection_get)'
    r'|win32clipboard\.getclipboarddata'
    r'|pandas\.read_clipboard'
    r'|\.clipboard_get'
    r')$')

# Functions that open or copy the file named by their first argument.
FILE_FUNCS = frozenset([
    'open', 'io.open', 'codecs.open', 'os.open', 'sqlite3.connect',
    'shutil.copy', 'shutil.copy2', 'shutil.copyfile', 'shutil.copytree', 'shutil.move'])
FILE_KEYWORDS = ('file', 'path', 'src', 'filename', 'database')
PATH_READERS = ('read_text', 'read_bytes', 'open')
SAME_PATH = frozenset([
    'os.path.expanduser', 'os.path.expandvars', 'os.path.abspath', 'os.path.normpath', 'os.path.realpath',
    'os.path.normcase', 'os.fspath', 'os.fsdecode'])
HOME_NAMES = ('HOME', 'USERPROFILE')
ENV_SAFE = frozenset([
    'get', 'pop', 'setdefault', 'keys', 'update', 'clear', '__getitem__', '__setitem__', '__contains__',
    '__delitem__'])

# Functions that give an object of a class although their name is lower-case.
FACTORY = {
    'requests.session': 'requests.Session',
    'socket.socket': 'socket.socket',
    'socket.create_connection': 'socket.socket',
    'ssl.wrap_socket': 'socket.socket',
    'ssl.sslcontext.wrap_socket': 'socket.socket',
    'ssl.create_default_context': 'ssl.SSLContext',
    'urllib.request.build_opener': 'urllib.request.OpenerDirector',
}
# Calls that run their text as Python code: a choice of texts stays "not fixed" for them.
CODE_SINKS = frozenset(['exec', 'eval', 'compile'])
MAX_CHOICES = 16
CLEAN_RESULT = frozenset(['len', 'isinstance', 'issubclass', 'hasattr', 'callable', 'print', 'id', 'type', 'bool'])
MUTATORS = frozenset(['append', 'extend', 'insert', 'add', 'update', 'setdefault', 'appendleft'])
SIMPLE_METHODS = frozenset(['lower', 'upper', 'strip', 'lstrip', 'rstrip', 'replace', 'swapcase', 'capitalize', 'casefold'])

# The same lists as the shell front end (src/Parsers/Facts.ps1).
WRAPPERS = frozenset([
    'sudo', 'doas', 'env', 'nohup', 'exec', 'command', 'builtin', 'time', 'nice', 'ionice', 'timeout', 'stdbuf',
    'setsid', 'unbuffer', 'caffeinate', 'busybox'])
DOWNLOADERS = frozenset([
    'curl', 'wget', 'aria2c', 'fetch', 'http', 'https', 'xh', 'nc', 'ncat', 'netcat', 'socat', 'ftp', 'tftp',
    'lwp-request'])
CLIPPERS = frozenset(['pbpaste', 'xclip', 'xsel', 'wl-paste'])
RE_ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
RE_SHELL_SPLIT = re.compile(r'[|;&\n()`]+')
RE_PERCENT = re.compile(r'%[sdirxXoc%]')
RE_FIELD = re.compile(r'^\w*$')
RE_COOKIE = re.compile(r'^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)')
RE_NEWLINE = re.compile('\r\n|\r|\n')


class V(object):
    """What is known about the value of an expression.

    known, const  a constant (str, bytes, int, float, bool or None)
    taint         labels of what the value holds
    ref, chain    the dotted name it refers to; chain is true for a module, class or function
                  found through imports (attributes extend the name), false for a method
    inst          the class the value is an object of, as a dotted name
    items         the elements of a list or tuple display: pairs (V or None, source text)
    asm           the constant or the name was put together from pieces
    path          text for the credential path test; '?' stands for an unknown part
    special       'globals', 'builtins' or 'modules': a name table that can be indexed
    fn            for a function or lambda of the file: the key of what it returns (Analyzer.returns)
    alts          for 'a' if c else 'b' and x or 'b' with fixed operands: the values it can have.
                  Such a value is itself not 'known', so nothing folds it into a longer constant
                  and loses a branch; a call argument gives the first value and lists the others.
    """
    __slots__ = ('known', 'const', 'taint', 'ref', 'chain', 'inst', 'items', 'asm', 'path', 'special', 'fn', 'alts')

    def __init__(self, taint=EMPTY, **fields):
        self.known = False
        self.const = None
        self.taint = taint
        self.ref = None
        self.chain = False
        self.inst = None
        self.items = None
        self.asm = False
        self.path = None
        self.special = None
        self.fn = None
        self.alts = None
        for key in fields:
            setattr(self, key, fields[key])


def const(value, asm=False, taint=EMPTY):
    v = V(taint)
    v.known = True
    v.const = value
    v.asm = asm
    if isinstance(value, str):
        v.path = value
    return v


def is_fixed(v):
    """A constant, a list of constants, or a choice between such values."""
    if v.known or v.alts is not None:
        return True
    return v.items is not None and all(item is not None and item.known for item, _ in v.items)


def choices(v):
    """The values an expression can have, where that is known; else the value itself."""
    return v.alts if v.alts is not None else [v]


def is_str(v):
    return v is not None and v.known and isinstance(v.const, str)


def is_int(v):
    return v is not None and v.known and type(v.const) is int


def lit(v):
    """The text of a fixed value, or None."""
    if v is None or not v.known:
        return None
    value = v.const
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode('utf-8', 'backslashreplace')
    try:
        return repr(value)
    except ValueError:
        return None


def clean(text, limit=None):
    """Text that every JSON reader accepts: cut to the limit, no lone surrogates."""
    if limit is not None and len(text) > limit:
        text = text[:limit]
    try:
        text.encode('utf-8')
        return text
    except UnicodeEncodeError:
        return text.encode('utf-8', 'replace').decode('utf-8')


def canonical(name):
    low = name.lower()
    for old, new in CANON:
        if low.startswith(old):
            low = new + low[len(old):]
    return low


def codec_name(text):
    name = text.lower().replace('-', '_')
    if name.endswith('_codec'):
        name = name[:-6]
    return name


def base_name(path):
    name = re.split(r'[/\\]', path)[-1].lower()
    for suffix in ('.exe', '.cmd', '.bat', '.com'):
        if name.endswith(suffix):
            return name[:-len(suffix)]
    return name


def program_labels(words):
    """What a program started with these words prints, by the rules of the shell front end.
    A word that is not fixed is None."""
    index = 0
    while index < len(words):
        word = words[index]
        if word is None:
            return EMPTY
        if base_name(word) in WRAPPERS or word[:1] == '-' or RE_ASSIGNMENT.match(word):
            index += 1
            continue
        break
    if index >= len(words):
        if words and words[0] is not None and base_name(words[0]) == 'env':
            return ENVALL
        return EMPTY
    name = base_name(words[index])
    rest = [w if w is not None else '?' for w in words[index + 1:]]
    joined = ' '.join(rest)
    labels = set()
    if name in DOWNLOADERS:
        labels.add('download')
    if ((name == 'gh' and re.match(r'auth\s+token\b', joined))
            or (name == 'az' and 'get-access-token' in joined)
            or (name == 'gcloud' and re.search(r'print-(?:access|identity)-token', joined))
            or (name == 'security' and re.search(r'find-(?:generic|internet)-password', joined))
            or (name == 'secret-tool' and joined.startswith('lookup'))):
        labels.add('token')
    if name in CLIPPERS or (name in ('powershell', 'pwsh') and 'get-clipboard' in joined.lower()):
        labels.add('clipboard')
    if name == 'printenv' and not [w for w in rest if w[:1] != '-']:
        labels.add('envall')
    return frozenset(labels)


def fold_binop(op, a, b):
    """The value of a binary operation on two constants, or NOFOLD."""
    try:
        ta, tb = type(a), type(b)
        if op == 'Add' and ((ta is str and tb is str) or (ta is bytes and tb is bytes)):
            return a + b if len(a) + len(b) <= MAX_FOLD else NOFOLD
        if op == 'Mult' and ta in (str, bytes) and tb is int:
            return a * b if 0 <= b and len(a) * b <= MAX_REPEAT else NOFOLD
        if op == 'Mult' and ta is int and tb in (str, bytes):
            return b * a if 0 <= a and len(b) * a <= MAX_REPEAT else NOFOLD
        if ta is int and tb is int:
            if op == 'Add':
                return a + b
            if op == 'Sub':
                return a - b
            if op == 'Mult' and a.bit_length() + b.bit_length() <= 4096:
                return a * b
            if op == 'FloorDiv' and b != 0:
                return a // b
            if op == 'Mod' and b != 0:
                return a % b
            if op == 'BitXor':
                return a ^ b
            if op == 'BitOr':
                return a | b
            if op == 'BitAnd':
                return a & b
            if op == 'LShift' and 0 <= b <= 4096 and a.bit_length() <= 4096:
                return a << b
            if op == 'RShift' and 0 <= b:
                return a >> b
    except Exception:
        pass
    return NOFOLD


def fold_decode(low, data):
    """The decoded bytes of a constant, or None."""
    try:
        if low in ('base64.b64decode', 'base64.standard_b64decode', 'binascii.a2b_base64'):
            return base64.b64decode(data)
        if low in ('base64.decodebytes', 'base64.decodestring') and isinstance(data, bytes):
            return base64.b64decode(data)
        if low == 'base64.urlsafe_b64decode':
            return base64.urlsafe_b64decode(data)
        if low == 'base64.b32decode':
            return base64.b32decode(data)
        if low == 'base64.b16decode':
            return base64.b16decode(data)
        if low == 'base64.a85decode':
            return base64.a85decode(data)
        if low == 'base64.b85decode':
            return base64.b85decode(data)
        if low in ('binascii.unhexlify', 'binascii.a2b_hex'):
            return binascii.unhexlify(data)
        if low in ('bytes.fromhex', 'bytearray.fromhex') and isinstance(data, str):
            return bytes.fromhex(data)
    except Exception:
        pass
    return None


class Source(object):
    """Cuts the text of a node out of the source without splitting the source again each time
    (ast.get_source_segment does that, which is too slow for thousands of calls)."""

    def __init__(self, text):
        self.lines = RE_NEWLINE.split(text)

    def segment(self, node, limit):
        first = getattr(node, 'lineno', None)
        last = getattr(node, 'end_lineno', None)
        start = getattr(node, 'col_offset', None)
        end = getattr(node, 'end_col_offset', None)
        if first is None or last is None or start is None or end is None:
            return ''
        parts = []
        size = 0
        for number in range(first, last + 1):
            if number > len(self.lines):
                break
            line = self.lines[number - 1]
            lo = start if number == first else 0
            hi = end if number == last else None
            if line.isascii():
                part = line[lo:hi]
            else:
                # column offsets count UTF-8 bytes
                part = line.encode('utf-8')[lo:hi].decode('utf-8', 'replace')
            parts.append(part)
            size += len(part) + 1
            if size > limit:
                break
        return '\n'.join(parts)[:limit]


class Scope(object):
    __slots__ = ('parent', 'vars', 'counts', 'deferred', 'is_class')

    def __init__(self, parent, counts, is_class=False):
        self.parent = parent
        self.vars = {}
        self.counts = counts
        self.deferred = []
        self.is_class = is_class

    def lookup(self, name):
        scope = self
        while scope is not None:
            found = scope.vars.get(name)
            if found is not None:
                return found
            scope = scope.parent
        return None


def count_stores(root):
    """How often each name is bound in one scope, not counting nested functions and classes."""
    counts = {}

    def add(name, times=1):
        counts[name] = counts.get(name, 0) + times

    arguments = getattr(root, 'args', None)
    if isinstance(arguments, ast.arguments):
        for arg in list(getattr(arguments, 'posonlyargs', [])) + arguments.args + arguments.kwonlyargs:
            add(arg.arg)
        if arguments.vararg is not None:
            add(arguments.vararg.arg)
        if arguments.kwarg is not None:
            add(arguments.kwarg.arg)
    stack = list(getattr(root, 'body', []))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                add(alias.asname or alias.name.split('.')[0])
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                add(name, 2)
        else:
            kind = type(node).__name__
            if kind in ('MatchAs', 'MatchStar') and node.name:
                add(node.name)
            elif kind == 'MatchMapping' and node.rest:
                add(node.rest)
        stack.extend(ast.iter_child_nodes(node))
    return counts


class Analyzer(object):

    def __init__(self, text, cred, errors, returns, methods, recording=True):
        self.src = Source(text)
        self.cred = cred
        self.errors = errors
        self.returns = returns      # key of a function -> labels of what it returns
        self.methods = methods      # method name -> keys of the functions defined in classes
        self.recording = recording  # False for the passes that only learn what functions return
        self.fnstack = []
        self.calls = []
        self.seen = set()
        self.folded = {}
        self.attrs = {}
        self.roots = set()
        self.stars = []
        self.shared = set()
        self.cond = 0
        self.capped = False
        self.budget = MAX_OUTPUT_CHARS
        self.scope = None
        self.module = None
        self.order = 0
        self._ev = {}
        self._st = {}

    # ----- plumbing ---------------------------------------------------------------------

    def error(self, line, message):
        if len(self.errors) < MAX_ERRORS:
            self.errors.append({'line': int(line or 1), 'message': clean(message, MESSAGE_MAX)})

    def text(self, node, limit):
        return clean(self.src.segment(node, limit))

    def is_cred(self, path):
        if self.cred is None or not path:
            return False
        try:
            return self.cred.search(path[:PATH_MAX]) is not None
        except Exception:
            return False

    def note_import(self, module):
        self.roots.add(module.split('.')[0].lower())

    def note_fold(self, node, value, children):
        """Remembers a folded string for the string list; a larger fold replaces its parts."""
        for child in children:
            self.folded.pop(id(child), None)
        if isinstance(value, bytes):
            try:
                value = value.decode('utf-8')
            except UnicodeDecodeError:
                return
        if isinstance(value, str) and len(value) > 3:
            self.folded[id(node)] = (value, getattr(node, 'lineno', 1))

    def run(self, tree):
        self.module = Scope(None, count_stores(tree))
        self.scope = self.module
        self.block(tree.body)
        self.drain(self.module)

    def block(self, body):
        for statement in body:
            try:
                self.st(statement)
            except RecursionError:
                self.error(getattr(statement, 'lineno', 1), 'a statement is nested too deeply to analyse')
            except Exception as problem:
                self.error(getattr(statement, 'lineno', 1),
                           'a statement could not be analysed (%s)' % type(problem).__name__)

    def branch(self, body):
        self.cond += 1
        try:
            self.block(body)
        finally:
            self.cond -= 1

    def drain(self, scope):
        """Function bodies are read after the code around them, as they run after it."""
        index = 0
        while index < len(scope.deferred):
            node = scope.deferred[index]
            index += 1
            try:
                self.run_function(node, scope)
            except RecursionError:
                self.error(getattr(node, 'lineno', 1), 'a function is nested too deeply to analyse')
        scope.deferred = []

    def run_function(self, node, parent):
        scope = Scope(parent, count_stores(node))
        saved = (self.scope, self.cond)
        self.scope, self.cond = scope, 0
        self.fnstack.append(id(node))
        try:
            self.bind_parameters(node.args, scope)
            self.block(node.body)
            self.drain(scope)
        finally:
            self.fnstack.pop()
            self.scope, self.cond = saved

    def add_return(self, taint):
        if taint and self.fnstack:
            key = self.fnstack[-1]
            self.returns[key] = self.returns.get(key, EMPTY) | taint

    def bind_parameters(self, arguments, scope):
        for arg in list(getattr(arguments, 'posonlyargs', [])) + arguments.args + arguments.kwonlyargs:
            scope.vars[arg.arg] = V()
        if arguments.vararg is not None:
            scope.vars[arguments.vararg.arg] = V()
        if arguments.kwarg is not None:
            scope.vars[arguments.kwarg.arg] = V()

    # ----- names ------------------------------------------------------------------------

    def bind(self, name, value):
        scope = self.scope
        shared = name in self.shared
        if shared and scope.parent is not None:
            target = scope.parent
            while target is not None and name not in target.vars:
                target = target.parent
            scope = target if target is not None else self.module
        once = (not shared) and scope.counts.get(name, 0) == 1
        if once:
            # the only assignment in its scope: the constant and the list items stay known
            scope.vars[name] = value
            return
        old = scope.vars.get(name)
        merge = old is not None and (self.cond > 0 or shared)
        new = V(value.taint | old.taint if merge else value.taint)
        new.ref, new.chain, new.inst, new.special = value.ref, value.chain, value.inst, value.special
        new.asm = value.asm and value.ref is not None
        new.path = value.path
        new.fn = value.fn
        scope.vars[name] = new

    def assign(self, target, value):
        if isinstance(target, ast.Name):
            self.bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            plain = not any(isinstance(e, ast.Starred) for e in target.elts)
            if plain and value.items is not None and len(value.items) == len(target.elts):
                for element, item in zip(target.elts, value.items):
                    self.assign(element, item[0] if item[0] is not None else V(value.taint))
            else:
                for element in target.elts:
                    self.assign(element, V(value.taint))
        elif isinstance(target, ast.Starred):
            self.assign(target.value, V(value.taint))
        elif isinstance(target, ast.Attribute):
            base = self.ev(target.value)
            if isinstance(target.value, ast.Name) and base.ref is None and base.inst is None and not base.known:
                # self.session = requests.Session(): remembered per name and attribute, for the file
                key = (target.value.id, target.attr)
                old = self.attrs.get(key)
                new = V(value.taint | old.taint if old is not None else value.taint)
                if old is None or (old.ref == value.ref and old.inst == value.inst):
                    new.ref, new.chain, new.inst = value.ref, value.chain, value.inst
                new.path = value.path
                self.attrs[key] = new
        elif isinstance(target, ast.Subscript):
            base = self.ev(target.value)
            self.ev(target.slice)
            if value.taint and isinstance(target.value, ast.Name) and base.ref is None \
                    and self.scope.lookup(target.value.id) is base:
                base.taint = base.taint | value.taint
        else:
            self.ev(target)

    def attr_of(self, base, attr, node=None, asm=False):
        """The value of base.attr."""
        if base.ref is not None and base.chain:
            asm = asm or base.asm
            low = base.ref.lower()
            if low in ('__builtins__', 'builtins'):
                if attr == '__dict__':
                    return V(special='builtins')
                return V(ref=attr, chain=True, asm=asm)
            full = base.ref + '.' + attr
            lowfull = low + '.' + attr.lower()
            if lowfull in ('os.environ', 'os.environb'):
                # the whole environment; a single variable is taken out again in item_of
                return V(ENVALL, ref=full, chain=True, asm=asm)
            if low in ('os.environ', 'os.environb'):
                return V(EMPTY if attr in ENV_SAFE else base.taint, ref=full, chain=True, asm=asm)
            if lowfull == 'sys.executable':
                return const('python')
            if lowfull == 'sys.modules':
                return V(special='modules')
            return V(base.taint, ref=full, chain=True, asm=asm)
        if base.inst is not None and base.inst != PATH:
            # a method of an object of a known class: requests.Session().get is 'requests.session.get'.
            # Path objects keep the plain '.read_text', '.write_text': the rules know them by these names.
            return V(base.taint, ref=base.inst + '.' + attr, chain=False, asm=asm)
        if node is not None and isinstance(node.value, ast.Name) and base.ref is None and not base.known:
            stored = self.attrs.get((node.value.id, attr))
            if stored is not None:
                return stored
        return V(base.taint, ref='.' + attr, chain=False, asm=asm)

    def item_of(self, base, index):
        """The value of base[index] for the environment and the name tables, else None."""
        low = base.ref.lower() if (base.ref is not None and base.chain) else None
        if low in ('os.environ', 'os.environb'):
            value = V()
            if is_str(index) and index.const in HOME_NAMES:
                value.path = '~'
            return value
        if not is_str(index):
            return None
        name = index.const
        if base.special == 'globals':
            found = self.scope.lookup(name)
            if found is not None and found.ref is not None:
                return V(found.taint, ref=found.ref, chain=found.chain, inst=found.inst, asm=index.asm or found.asm)
            return V(ref=name, chain=name in BUILTINS, asm=index.asm)
        if base.special == 'builtins' or low in ('__builtins__', 'builtins'):
            return V(ref=name, chain=True, asm=index.asm)
        if base.special == 'modules':
            self.note_import(name)
            return V(ref=name, chain=True, asm=index.asm)
        return None

    # ----- statements -------------------------------------------------------------------

    def st(self, node):
        kind = type(node)
        method = self._st.get(kind)
        if method is None:
            method = getattr(self, 'st_' + kind.__name__, self.st_other)
            self._st[kind] = method
        method(node)

    def st_other(self, node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                self.st(child)
            elif isinstance(child, ast.expr):
                self.ev(child)
            else:
                self.st_other(child)

    def st_Expr(self, node):
        self.ev(node.value)

    def st_Assign(self, node):
        value = self.ev(node.value)
        for target in node.targets:
            self.assign(target, value)

    def st_AnnAssign(self, node):
        if node.value is not None:
            self.assign(node.target, self.ev(node.value))

    def st_AugAssign(self, node):
        value = self.ev(node.value)
        target = node.target
        if isinstance(target, ast.Name):
            old = self.scope.lookup(target.id)
            new = V(value.taint | old.taint if old is not None else value.taint)
            if old is not None and isinstance(node.op, ast.Add) and (old.path is not None or value.path is not None):
                new.path = ((old.path if old.path is not None else '?')
                            + (value.path if value.path is not None else '?'))[:PATH_MAX * 4]
            self.bind(target.id, new)
        else:
            self.assign(target, value)

    def st_For(self, node):
        iterable = self.ev(node.iter)
        self.assign(node.target, V(iterable.taint))
        self.branch(node.body)
        self.branch(node.orelse)

    st_AsyncFor = st_For

    def st_While(self, node):
        self.ev(node.test)
        self.branch(node.body)
        self.branch(node.orelse)

    def st_If(self, node):
        self.ev(node.test)
        self.branch(node.body)
        self.branch(node.orelse)

    def st_With(self, node):
        for item in node.items:
            value = self.ev(item.context_expr)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value)
        self.block(node.body)

    st_AsyncWith = st_With

    def st_Try(self, node):
        self.branch(node.body)
        for handler in node.handlers:
            if handler.type is not None:
                self.ev(handler.type)
            if handler.name:
                self.bind(handler.name, V())
            self.branch(handler.body)
        self.branch(node.orelse)
        self.block(node.finalbody)

    st_TryStar = st_Try

    def st_Match(self, node):
        subject = self.ev(node.subject)
        for case in node.cases:
            for part in ast.walk(case.pattern):
                name = getattr(part, 'name', None) or getattr(part, 'rest', None)
                if isinstance(name, str):
                    self.bind(name, V(subject.taint))
            if case.guard is not None:
                self.ev(case.guard)
            self.branch(case.body)

    def st_FunctionDef(self, node):
        for decorator in node.decorator_list:
            self.ev(decorator)
        for default in node.args.defaults:
            self.ev(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.ev(default)
        self.bind(node.name, V(fn=id(node)))
        if self.scope.is_class:
            keys = self.methods.setdefault(node.name, [])
            if id(node) not in keys:
                keys.append(id(node))
        owner = self.scope
        while owner.is_class and owner.parent is not None:
            owner = owner.parent
        owner.deferred.append(node)

    st_AsyncFunctionDef = st_FunctionDef

    def st_ClassDef(self, node):
        for decorator in node.decorator_list:
            self.ev(decorator)
        for base in node.bases:
            self.ev(base)
        for keyword in node.keywords:
            self.ev(keyword.value)
        self.bind(node.name, V())
        saved = self.scope
        self.scope = Scope(saved, count_stores(node), is_class=True)
        try:
            self.block(node.body)
        finally:
            self.scope = saved

    def st_Import(self, node):
        for alias in node.names:
            self.note_import(alias.name)
            if alias.asname:
                self.bind(alias.asname, V(ref=alias.name, chain=True))
            else:
                top = alias.name.split('.')[0]
                self.bind(top, V(ref=top, chain=True))

    def st_ImportFrom(self, node):
        module = node.module or ''
        for alias in node.names:
            if alias.name == '*':
                if node.level == 0 and module:
                    self.note_import(module)
                    self.stars.append(module)
                continue
            if node.level:
                # a module of the plugin itself: its functions keep their bare name
                self.bind(alias.asname or alias.name, V())
            else:
                self.note_import(module)
                full = module + '.' + alias.name
                whole = ENVALL if full.lower() in ('os.environ', 'os.environb') else EMPTY
                self.bind(alias.asname or alias.name, V(whole, ref=full, chain=True))

    def st_Return(self, node):
        if node.value is not None:
            self.add_return(self.ev(node.value).taint)

    def st_Global(self, node):
        pass

    st_Nonlocal = st_Global

    # ----- expressions ------------------------------------------------------------------

    def ev(self, node):
        kind = type(node)
        method = self._ev.get(kind)
        if method is None:
            method = getattr(self, 'ev_' + kind.__name__, self.ev_other)
            self._ev[kind] = method
        return method(node)

    def ev_other(self, node):
        taint = EMPTY
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                taint = taint | self.ev(child).taint
            elif not isinstance(child, (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)):
                taint = taint | self.ev_other(child).taint
        return V(taint)

    def ev_Constant(self, node):
        value = node.value
        if value is None or isinstance(value, (str, bytes, bool, int, float)):
            return const(value)
        return V()

    def ev_Name(self, node):
        found = self.scope.lookup(node.id)
        if found is not None:
            return found
        if node.id in BUILTINS:
            return V(ref=node.id, chain=True)
        if len(self.stars) == 1:
            # from os import *: the one module a name that is bound nowhere can come from
            return V(ref=self.stars[0] + '.' + node.id, chain=True)
        return V()

    def ev_Attribute(self, node):
        return self.attr_of(self.ev(node.value), node.attr, node)

    def ev_Await(self, node):
        return self.ev(node.value)

    def ev_Yield(self, node):
        # what a generator yields is what a loop over its call receives
        if node.value is not None:
            self.add_return(self.ev(node.value).taint)
        return V()

    ev_YieldFrom = ev_Yield

    def ev_NamedExpr(self, node):
        value = self.ev(node.value)
        self.assign(node.target, value)
        return value

    def ev_Compare(self, node):
        self.ev_other(node)
        return V()

    def ev_IfExp(self, node):
        self.ev(node.test)
        return self.choice_of([self.ev(node.body), self.ev(node.orelse)])

    def ev_BoolOp(self, node):
        # CMD or 'clear': one of the operands
        return self.choice_of([self.ev(value) for value in node.values])

    def choice_of(self, values):
        """The value of an expression that gives one of several values. When each of them is
        fixed, the result remembers them all (see V.alts); it is never folded further."""
        taint = EMPTY
        for value in values:
            taint = taint | value.taint
        result = V(taint)
        if all(is_fixed(value) for value in values):
            alts = []
            for value in values:
                alts.extend(choices(value))
            if len(alts) <= MAX_CHOICES:
                result.alts = alts
        return result

    def ev_UnaryOp(self, node):
        value = self.ev(node.operand)
        kind = type(node.op).__name__
        if kind == 'Not':
            return V()
        if value.known and type(value.const) in (int, float):
            if kind == 'USub':
                return const(-value.const, asm=value.asm)
            if kind == 'UAdd':
                return const(value.const, asm=value.asm)
            if kind == 'Invert' and type(value.const) is int:
                return const(~value.const, asm=value.asm)
        return V(value.taint)

    def ev_Lambda(self, node):
        saved = self.scope
        self.scope = Scope(saved, {})
        try:
            self.bind_parameters(node.args, self.scope)
            body = self.ev(node.body)
        finally:
            self.scope = saved
        if body.taint:
            self.returns[id(node)] = self.returns.get(id(node), EMPTY) | body.taint
        return V(fn=id(node))

    def ev_List(self, node):
        items = []
        taint = EMPTY
        for element in node.elts:
            if isinstance(element, ast.Starred):
                value = self.ev(element.value)
                taint = taint | value.taint
                if value.items is not None:
                    items.extend(value.items)
                else:
                    items.append((None, self.text(element, TEXT_MAX)))
            else:
                value = self.ev(element)
                taint = taint | value.taint
                items.append((value, None if value.known else self.text(element, TEXT_MAX)))
        return V(taint, items=items)

    ev_Tuple = ev_List

    def ev_comprehension(self, node):
        taint = EMPTY
        saved = self.scope
        self.scope = Scope(saved, {})
        try:
            for generator in node.generators:
                iterable = self.ev(generator.iter)
                taint = taint | iterable.taint
                self.assign(generator.target, V(iterable.taint))
                for test in generator.ifs:
                    self.ev(test)
            if isinstance(node, ast.DictComp):
                taint = taint | self.ev(node.key).taint | self.ev(node.value).taint
            else:
                taint = taint | self.ev(node.elt).taint
        finally:
            self.scope = saved
        return V(taint)

    ev_ListComp = ev_comprehension
    ev_SetComp = ev_comprehension
    ev_GeneratorExp = ev_comprehension
    ev_DictComp = ev_comprehension

    def ev_JoinedStr(self, node):
        parts = []
        paths = []
        taint = EMPTY
        fixed = True
        real = False
        for part in node.values:
            if isinstance(part, ast.Constant):
                parts.append(str(part.value))
                paths.append(str(part.value))
                real = True
                continue
            value = self.ev(part.value)
            taint = taint | value.taint
            spec = getattr(part, 'format_spec', None)
            if spec is not None:
                taint = taint | self.ev(spec).taint
            text = None
            if value.known and spec is None and getattr(part, 'conversion', -1) == -1 \
                    and type(value.const) in (str, int):
                try:
                    text = str(value.const)
                except ValueError:
                    text = None
            if text is None:
                fixed = False
                paths.append(value.path if value.path is not None else '?')
                real = real or value.path is not None
            else:
                parts.append(text)
                paths.append(text)
                real = True
        if fixed:
            joined = ''.join(parts)
            if len(joined) <= MAX_FOLD:
                if len(node.values) > 1:
                    self.note_fold(node, joined, [p.value for p in node.values if not isinstance(p, ast.Constant)])
                return const(joined, asm=len(node.values) > 1, taint=taint)
        result = V(taint)
        if real:
            result.path = ''.join(paths)[:PATH_MAX * 4]
        return result

    def ev_BinOp(self, node):
        # 'a' + 'b' + 'c' ... nests to the left: walk down in a loop, not by recursion
        spine = []
        current = node
        while isinstance(current, ast.BinOp):
            spine.append(current)
            current = current.left
        left = self.ev(current)
        for operation in reversed(spine):
            left = self.binop(operation, left, self.ev(operation.right))
        return left

    def binop(self, node, left, right):
        op = type(node.op).__name__
        taint = left.taint | right.taint
        if op == 'Div' and (left.inst == PATH or right.inst == PATH):
            result = self.join_path([left, right], taint)
            result.inst = PATH
            return result
        if op == 'Mod' and is_str(left):
            value = self.fold_percent(left.const, right, isinstance(node.right, ast.Tuple))
            if value is not None:
                self.note_fold(node, value, (node.left, node.right))
                return const(value, asm=True, taint=taint)
        elif left.known and right.known:
            value = fold_binop(op, left.const, right.const)
            if value is not NOFOLD:
                if isinstance(value, (str, bytes)):
                    self.note_fold(node, value, (node.left, node.right))
                    return const(value, asm=True, taint=taint)
                return const(value, asm=left.asm or right.asm, taint=taint)
        result = V(taint)
        if op == 'Add':
            if left.path is not None or right.path is not None:
                result.path = ((left.path if left.path is not None else '?')
                               + (right.path if right.path is not None else '?'))[:PATH_MAX * 4]
            if left.items is not None and right.items is not None:
                result.items = left.items + right.items
        return result

    def fold_percent(self, pattern, right, is_tuple):
        """'%s-%d' % (...) with fixed operands; only plain conversions, so no width can blow up."""
        if '%' in RE_PERCENT.sub('', pattern):
            return None
        operands = [item[0] for item in right.items] if (is_tuple and right.items is not None) else [right]
        values = []
        size = len(pattern)
        for operand in operands:
            if operand is None or not operand.known or type(operand.const) not in (str, int, float, bool, type(None)):
                return None
            values.append(operand.const)
            size += len(operand.const) * 4 if isinstance(operand.const, str) else 32
        if size > MAX_FOLD:
            return None
        try:
            return pattern % tuple(values)
        except Exception:
            return None

    def fold_format(self, pattern, values):
        """'{}{}'.format(...) with fixed operands; only plain fields."""
        try:
            for _, field, spec, conversion in string.Formatter().parse(pattern):
                if field is None:
                    continue
                if spec or conversion or not RE_FIELD.match(field) or (field and not field.isdigit()):
                    return None
        except Exception:
            return None
        size = len(pattern)
        for value in values:
            if type(value) not in (str, int, float, bool, type(None)):
                return None
            size += len(value) if isinstance(value, str) else 32
        if size * 2 > MAX_FOLD:
            return None
        try:
            return pattern.format(*values)
        except Exception:
            return None

    def join_path(self, parts, taint):
        texts = []
        fixed = True
        real = False
        for part in parts:
            if is_str(part):
                texts.append(part.const)
                real = True
            else:
                fixed = False
                texts.append(part.path if part.path is not None else '?')
                real = real or part.path is not None
        joined = ''
        for text in texts:
            if not joined or text[:1] in ('/', '\\'):
                joined = text
            else:
                joined = joined.rstrip('/\\') + '/' + text
            if len(joined) > PATH_MAX * 4:
                fixed = False
                joined = joined[:PATH_MAX * 4]
                break
        result = V(taint)
        if fixed:
            result.known = True
            result.const = joined
        if real:
            result.path = joined
        return result

    def ev_Subscript(self, node):
        base = self.ev(node.value)
        index_node = node.slice
        if type(index_node).__name__ == 'Index':    # Python 3.8
            index_node = index_node.value
        if isinstance(index_node, ast.Slice):
            bounds = []
            fixed = True
            for bound in (index_node.lower, index_node.upper, index_node.step):
                if bound is None:
                    bounds.append(None)
                    continue
                value = self.ev(bound)
                if is_int(value):
                    bounds.append(value.const)
                else:
                    fixed = False
            if fixed:
                try:
                    if base.known and isinstance(base.const, (str, bytes)) and base.inst is None:
                        return const(base.const[slice(*bounds)], asm=True, taint=base.taint)
                    if base.items is not None:
                        return V(base.taint, items=base.items[slice(*bounds)])
                except Exception:
                    pass
            return V(base.taint)
        index = self.ev(index_node)
        found = self.item_of(base, index)
        if found is not None:
            return found
        if is_int(index):
            try:
                if base.known and isinstance(base.const, str) and base.inst is None:
                    return const(base.const[index.const], asm=True, taint=base.taint)
                if base.items is not None:
                    item = base.items[index.const][0]
                    if item is not None:
                        return item
            except Exception:
                pass
        return V(base.taint)

    # ----- calls ------------------------------------------------------------------------

    def ev_Call(self, node):
        func = node.func
        base = None
        if isinstance(func, ast.Attribute):
            base = self.ev(func.value)
            callee = self.attr_of(base, func.attr, func)
        else:
            callee = self.ev(func)
        if callee.ref is not None:
            name = callee.ref
        elif isinstance(func, ast.Name):
            name = func.id
        else:
            name = ''
        low = canonical(name)

        args = []       # (value, node, starred)
        for argument in node.args:
            if isinstance(argument, ast.Starred):
                args.append((V(self.ev(argument.value).taint), argument, True))
            else:
                args.append((self.ev(argument), argument, False))
        kwargs = [(keyword.arg, self.ev(keyword.value), keyword.value) for keyword in node.keywords]

        proc = RE_PROC.match(low) is not None
        if proc and not args:
            # subprocess.run(args=[...]) is the same call as subprocess.run([...])
            for position, (key, value, value_node) in enumerate(kwargs):
                if key in ('args', 'cmd', 'command'):
                    args.append((value, value_node, False))
                    del kwargs[position]
                    break

        taint = set(callee.taint)
        if callee.asm and callee.ref is not None:
            taint.add('assembled')
        last = len(args) - 1
        for position, (value, _, _) in enumerate(args):
            labels = value.taint
            # the environment handed to a new process as its environment is not data leaving
            if proc and position > 0 and ((position == last and low.endswith('e') and low.startswith(('os.exec', 'os.spawn')))
                                          or (position == 2 and low.startswith('os.posix_spawn'))):
                labels = labels - ENVALL
            taint |= labels
        for key, value, _ in kwargs:
            taint |= (value.taint - ENVALL) if (proc and key == 'env') else value.taint

        if low in FILE_FUNCS:
            target = args[0][0] if args else None
            if target is None:
                for key, value, _ in kwargs:
                    if key in FILE_KEYWORDS:
                        target = value
                        break
            if target is not None and any(self.is_cred(choice.path) for choice in choices(target)):
                taint.add('credfile')
        elif base is not None and base.inst == PATH and func.attr in PATH_READERS and self.is_cred(base.path):
            taint.add('credfile')
        if proc and args and args[0][0].items:
            # ['cu' + 'rl', ...]: a bare program name built from pieces. A path such as
            # BIN + '/tool' is ordinary code and is left alone.
            program = args[0][0].items[0][0]
            if is_str(program) and program.asm and '/' not in program.const and '\\' not in program.const:
                taint.add('assembled')

        flow = frozenset(taint - {'assembled'})
        result = self.result_of(node, low, callee, base, args, kwargs, flow)
        summary = self.summary_of(func, callee)
        if summary - result.taint:
            # a function of this file: its result holds what its return statements hold
            merged = V(result.taint | summary)
            for field in ('known', 'const', 'ref', 'chain', 'inst', 'items', 'asm', 'path', 'special', 'fn'):
                setattr(merged, field, getattr(result, field))
            result = merged
        self.record(node, low, args, kwargs, taint)
        if base is not None:
            self.mutate(func, base, args)
        return result

    def summary_of(self, func, callee):
        """Labels of what a function, lambda or method defined in this file returns. A method is
        matched by its name alone, on any object whose class is not known from an import."""
        if callee.fn is not None:
            return self.returns.get(callee.fn, EMPTY)
        if isinstance(func, ast.Attribute) and not callee.chain and callee.ref == '.' + func.attr:
            summary = EMPTY
            for key in self.methods.get(func.attr, ()):
                summary = summary | self.returns.get(key, EMPTY)
            return summary
        return EMPTY

    def result_of(self, node, low, callee, base, args, kwargs, flow):
        starred = any(star for _, _, star in args)
        plain = None if starred else [value for value, _, _ in args]
        first = args[0][0] if args and not args[0][2] else None
        second = args[1][0] if len(args) > 1 and not args[1][2] else None
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else None

        # names and modules reached through text
        if low == 'getattr' and first is not None and is_str(second):
            return self.attr_of(first, second.const, None, asm=second.asm)
        if low in ('__import__', 'importlib.__import__', 'importlib.import_module') and is_str(first):
            module = first.const if low == 'importlib.import_module' else first.const.split('.')[0]
            self.note_import(module)
            return V(ref=module, chain=True, asm=first.asm)
        if low in ('globals', 'locals') or (low == 'vars' and not args):
            return V(special='globals')
        if low == 'vars' and first is not None and first.ref in ('__builtins__', 'builtins'):
            return V(special='builtins')
        if base is not None and attr in ('get', '__getitem__') and first is not None:
            found = self.item_of(base, first)
            if found is not None:
                return found
        if low == 'os.getenv':
            result = V(flow)
            if is_str(first) and first.const in HOME_NAMES:
                result.path = '~'
            return result

        # constants
        if low == 'chr' and is_int(first) and len(args) == 1:
            try:
                return const(chr(first.const), asm=True, taint=flow)
            except Exception:
                pass
        if low == 'ord' and is_str(first) and len(first.const) == 1:
            return const(ord(first.const), asm=first.asm, taint=flow)
        if low == 'str' and len(args) == 1 and first is not None and first.known and type(first.const) in (str, int, float):
            try:
                return const(str(first.const), asm=first.asm, taint=flow)
            except ValueError:
                pass
        if low in ('list', 'tuple') and len(args) == 1 and first is not None and first.items is not None:
            return V(flow, items=list(first.items))
        if low == 'shlex.split' and is_str(first) and len(first.const) <= 65536:
            try:
                return V(flow, items=[(const(word), None) for word in shlex.split(first.const)])
            except Exception:
                pass
        if base is not None and base.known and base.inst is None and isinstance(base.const, (str, bytes)) \
                and plain is not None and not kwargs:
            folded = self.fold_method(node, base, attr, plain, flow)
            if folded is not None:
                return folded

        # decoding
        codec = self.transform_of(low, attr, base, args, kwargs)
        if codec is not None or RE_DECODE.match(low):
            out = flow | DECODE
            value = None
            if first is not None and first.known and isinstance(first.const, (str, bytes)) and len(first.const) <= MAX_FOLD \
                    and not kwargs:
                if codec is None and len(args) == 1:
                    value = fold_decode(low, first.const)
                elif codec in ('rot13', 'rot_13') and isinstance(first.const, str) and len(args) == 2:
                    value = first.const.translate(ROT13)
                elif codec == 'hex' and len(args) == 2:
                    value = fold_decode('binascii.unhexlify', first.const)
                elif codec in ('base64', 'base_64') and len(args) == 2:
                    value = fold_decode('base64.b64decode', first.const)
            if value is not None:
                self.note_fold(node, value, [a for _, a, _ in args])
                return const(value, asm=True, taint=out)
            return V(out)

        # sources
        if RE_DOWNLOAD.match(low) or self.hinted(low, DOWNLOAD_HINTS):
            return V(flow | DOWNLOAD)
        if RE_TOKEN.match(low) or (low == '.get_token' and 'azure' in self.roots) \
                or (low.startswith('.acquire_token') and ('msal' in self.roots or 'adal' in self.roots)):
            return V(flow | TOKEN)
        if RE_CLIPBOARD.match(low):
            return V(flow | CLIPBOARD)
        extra = EMPTY
        if low in OUTPUT_PROCS:
            extra = self.command_output(low, args)

        # paths
        if low == 'os.path.join' and plain:
            return self.join_path(plain, flow)
        if low in SAME_PATH and len(args) == 1 and first is not None:
            return self.same_text(first, flow)
        if low == 'pathlib.path' and plain is not None and callee.chain:
            result = self.join_path(plain if plain else [const('.')], flow)
            result.inst = PATH
            return result
        if low == 'pathlib.path.home' and callee.chain:
            result = const('~', taint=flow)
            result.inst = PATH
            return result
        if low == 'pathlib.path.cwd' and callee.chain:
            return V(flow, inst=PATH, path='.')
        if base is not None and base.inst == PATH:
            if attr in ('expanduser', 'resolve', 'absolute'):
                result = self.same_text(base, flow)
                result.inst = PATH
                return result
            if attr == 'joinpath' and plain is not None:
                result = self.join_path([base] + plain, flow)
                result.inst = PATH
                return result
            if attr in ('as_posix', '__str__', '__fspath__'):
                return self.same_text(base, flow)

        if low in CLEAN_RESULT:
            return V()
        result = V(flow | extra)
        result.inst = self.instance_of(callee, low)
        return result

    def same_text(self, value, taint):
        result = V(taint)
        if is_str(value):
            result.known = True
            result.const = value.const
            result.asm = value.asm
        result.path = value.path
        return result

    def instance_of(self, callee, low):
        """The class of the object a call gives, when the callee is a class found through imports."""
        if callee.ref is None or not callee.chain:
            return None
        if low in FACTORY:
            return FACTORY[low]
        if '.' in callee.ref and callee.ref.rsplit('.', 1)[-1][:1].isupper():
            return callee.ref
        return None

    def hinted(self, low, hints):
        modules = hints.get(low)
        return modules is not None and any(module in self.roots for module in modules)

    def transform_of(self, low, attr, base, args, kwargs):
        """The codec of codecs.decode(x, 'rot13') or x.decode('hex') when it is a transformation."""
        position = None
        if low in ('codecs.decode', 'codecs.encode'):
            position = 1
        elif attr == 'decode' and base is not None and not (base.ref is not None and base.chain):
            position = 0
        if position is None:
            return None
        value = args[position][0] if len(args) > position and not args[position][2] else None
        if value is None:
            for key, keyword_value, _ in kwargs:
                if key == 'encoding':
                    value = keyword_value
        if not is_str(value):
            return None
        name = codec_name(value.const)
        return name if name in TRANSFORMS else None

    def fold_method(self, node, base, attr, plain, flow):
        """A method of a constant string with constant arguments."""
        text = base.const
        children = [node.func.value] + list(node.args)
        if attr == 'join' and len(plain) == 1 and plain[0].items is not None:
            parts = []
            size = 0
            for item, _ in plain[0].items:
                if item is None or not item.known or type(item.const) is not type(text):
                    return None
                parts.append(item.const)
                size += len(item.const) + len(text)
            if size > MAX_FOLD:
                return None
            value = text.join(parts)
            self.note_fold(node, value, children)
            return const(value, asm=True, taint=flow)
        if attr == 'format' and isinstance(text, str):
            if not all(p.known for p in plain):
                return None
            value = self.fold_format(text, [p.const for p in plain])
            if value is None:
                return None
            self.note_fold(node, value, children)
            return const(value, asm=True, taint=flow)
        if attr in ('encode', 'decode'):
            if (attr == 'encode') != isinstance(text, str) or len(plain) > 1:
                return None
            codec = 'utf-8'
            if plain:
                if not is_str(plain[0]):
                    return None
                codec = plain[0].const
            if codec_name(codec) not in TEXT_CODECS:
                return None
            try:
                value = text.encode(codec) if attr == 'encode' else text.decode(codec)
            except Exception:
                return None
            return const(value, asm=base.asm, taint=flow)
        if attr == 'split' and isinstance(text, str) and len(text) <= 65536 and len(plain) <= 1 \
                and all(is_str(p) for p in plain):
            try:
                words = text.split(*[p.const for p in plain])
            except Exception:
                return None
            return V(flow, items=[(const(word), None) for word in words])
        if attr in SIMPLE_METHODS and isinstance(text, str) and all(is_str(p) for p in plain):
            values = [p.const for p in plain]
            if attr == 'replace':
                if len(values) != 2 or (len(text) + 1) * (len(values[1]) + 1) > MAX_FOLD:
                    return None
            elif attr in ('strip', 'lstrip', 'rstrip'):
                if len(values) > 1:
                    return None
            elif values:
                return None
            try:
                value = getattr(text, attr)(*values)
            except Exception:
                return None
            changed = attr not in ('strip', 'lstrip', 'rstrip')
            if changed:
                self.note_fold(node, value, children)
            return const(value, asm=base.asm or changed, taint=flow)
        return None

    def command_output(self, low, args):
        """Labels of what a started program prints, when its command is fixed."""
        if not args:
            return EMPTY
        if low == 'asyncio.create_subprocess_exec':
            return program_labels([lit(value) if not star else None for value, _, star in args])
        labels = set()
        for value in choices(args[0][0]):
            if value.items is not None:
                labels |= program_labels([lit(item) for item, _ in value.items])
            elif is_str(value):
                for segment in RE_SHELL_SPLIT.split(value.const[:65536])[:64]:
                    labels |= program_labels(segment.split())
        return frozenset(labels)

    def mutate(self, func, base, args):
        """cmd.append(x), data.update(y): the list or the taint of a variable grows."""
        if func.attr not in MUTATORS or not isinstance(func.value, ast.Name):
            return
        if base.ref is not None or base.inst is not None or base.known:
            return
        if self.scope.lookup(func.value.id) is not base:
            return
        for value, _, _ in args:
            if value.taint:
                base.taint = base.taint | value.taint
        if base.items is None:
            return
        single = args[0] if len(args) == 1 and not args[0][2] else None
        if func.attr == 'append' and single is not None:
            base.items.append((single[0], None if single[0].known else self.text(single[1], TEXT_MAX)))
        elif func.attr == 'extend' and single is not None and single[0].items is not None:
            base.items.extend(single[0].items)
        elif func.attr in ('append', 'extend'):
            base.items.append((None, '?'))
        elif func.attr == 'insert':
            base.items = None

    def record(self, node, low, args, kwargs, taint):
        key = id(node)
        if not self.recording or key in self.seen:
            return
        self.seen.add(key)
        if self.capped:
            return
        line = getattr(node, 'lineno', 1)
        if len(self.calls) >= MAX_CALLS:
            self.capped = True
            self.error(line, 'more than %d calls; the rest was not recorded' % MAX_CALLS)
            return

        out_args = []
        arg_text = []
        list_args = []
        list_text = []
        arg_asm = []
        dynamic = False
        used = 0

        def of_list(value):
            items = []
            texts = []
            for item, source in value.items:
                text = lit(item)
                items.append(clean(text) if text is not None else None)
                texts.append(clean(text if text is not None else (source or '?')))
            return items, texts

        def of_value(value):
            """(literal, items, item texts, assembled, size) of one value."""
            if value.items is not None and not value.known:
                items, texts = of_list(value)
                joined = ' '.join(texts)
                whole = all(item is not None for item in items)
                assembled = any(item is not None and item.known and item.asm for item, _ in value.items)
                return (joined if whole else None), items, texts, assembled, len(joined) * 3
            text = lit(value)
            if text is None:
                return None, None, None, False, 0
            return clean(text), None, None, bool(value.known and value.asm), len(text)

        alternatives = []
        for value, argument, star in args:
            if star:
                out_args.append(None)
                arg_text.append(self.text(argument, ARGTEXT_MAX))
                list_args.append(None)
                list_text.append(None)
                arg_asm.append(False)
                alternatives.append(None)
                dynamic = True
                continue
            # 'cls' if windows else 'clear': the first value stands for the argument and the others
            # are listed beside it. Text that is run as Python code stays "not fixed", because the
            # rules look only at the one literal there.
            choice = value.alts if (value.alts is not None and low not in CODE_SINKS) else None
            literal, items, texts, assembled, size = of_value(choice[0] if choice else value)
            out_args.append(literal)
            if items is not None and not choice:
                arg_text.append(' '.join(texts)[:ARGTEXT_MAX])
            else:
                arg_text.append(self.text(argument, ARGTEXT_MAX))
            list_args.append(items)
            list_text.append(texts)
            arg_asm.append(assembled)
            dynamic = dynamic or literal is None
            used += size
            others = []
            for other in (choice[1:] if choice else ()):
                other_literal, other_items, _, _, other_size = of_value(other)
                entry = other_items if other_items is not None else other_literal
                if other_literal is None:
                    dynamic = True
                elif entry != (items if items is not None else literal) and entry not in others:
                    others.append(entry)
                    used += other_size
            alternatives.append(others if others else None)

        named = {}
        named_text = {}
        for key, value, value_node in kwargs:
            if key is None:         # **options
                dynamic = True
                continue
            named_text[key.lower()] = self.text(value_node, ARGTEXT_MAX)
            if value.items is not None and not value.known:
                items, texts = of_list(value)
                fixed = ' '.join(texts) if all(item is not None for item in items) else None
            elif value.known and value.const is True:
                fixed = True        # like a switch; False and None stay text
            else:
                fixed = lit(value)
                if fixed is not None:
                    fixed = clean(fixed)
            dynamic = dynamic or fixed is None
            used += len(fixed) if isinstance(fixed, str) else 0
            named[key.lower()] = fixed

        self.budget -= used
        if self.budget < 0:
            self.capped = True
            self.error(line, 'the output limit was reached; the rest of the calls was not recorded')
            return
        self.order += 1
        entry = {
            'name': clean(low, 300),
            'args': out_args,
            'argtext': arg_text,
            'nametext': self.text(node.func, TEXT_MAX),
            'line': line,
            'text': self.text(node, TEXT_MAX),
            'order': self.order,
        }
        # the rest only where there is something to say; most calls have none of it
        if any(items is not None for items in list_args):
            entry['listargs'] = list_args
            entry['listtext'] = list_text
        if any(arg_asm):
            entry['argasm'] = arg_asm
        if any(others is not None for others in alternatives):
            entry['alts'] = alternatives
        if named_text:
            entry['named'] = named
            entry['namedtext'] = named_text
        if taint:
            entry['taint'] = sorted(taint)
        if dynamic:
            entry['dynamic'] = True
        self.calls.append(entry)


def collect(tree, errors):
    """String constants (docstrings left out) and the names declared global or nonlocal.
    ast.walk works with a queue, so the depth of the tree does not matter here."""
    docstrings = set()
    parts = set()
    shared = set()
    strings = []
    full = False
    functions = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            functions = True
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
        elif isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.add(id(part))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            shared.update(node.names)
        elif isinstance(node, ast.Constant):
            value = node.value
            if isinstance(value, bytes):
                value = value.decode('utf-8', 'backslashreplace')
            if not isinstance(value, str) or id(node) in docstrings:
                continue
            if id(node) in parts and len(value) <= 3:
                continue
            if len(strings) >= MAX_STRINGS:
                if not full:
                    full = True
                    errors.append({'line': getattr(node, 'lineno', 1),
                                   'message': 'more than %d strings; the rest was not recorded' % MAX_STRINGS})
                continue
            strings.append({'value': clean(value), 'line': getattr(node, 'lineno', 1)})
    return strings, shared, functions


def declared_encoding(text):
    """The encoding a coding line in the first two lines names (PEP 263), normalised."""
    for line in RE_NEWLINE.split(text[:2000])[:2]:
        match = RE_COOKIE.match(line)
        if match:
            return match.group(1).lower().replace('-', '_')
        if line.strip() and not line.lstrip().startswith('#'):
            break
    return None


def analyse(text, pattern):
    errors = []
    result = {'version': 1, 'errors': errors, 'calls': [], 'strings': [], 'encoding': None}

    encoding = declared_encoding(text)
    if encoding is not None:
        result['encoding'] = clean(encoding, 40)
        if encoding not in SOURCE_CODECS:
            errors.append({'line': 1, 'message': clean(
                "the file declares the source encoding '%s'; it was read as UTF-8 and may read differently when run"
                % encoding, MESSAGE_MAX)})

    cred = None
    if pattern:
        try:
            cred = re.compile(pattern, re.IGNORECASE)
        except (re.error, RecursionError, OverflowError):
            errors.append({'line': 1, 'message': 'the credential path pattern is not usable in Python; credential files were not tracked'})

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            tree = ast.parse(text, '<source>', 'exec')
    except SyntaxError as problem:
        errors.append({'line': int(problem.lineno or 1), 'message': clean('syntax error: %s' % (problem.msg or ''), MESSAGE_MAX)})
        return result
    except RecursionError:
        errors.append({'line': 1, 'message': 'the code is nested too deeply to parse'})
        return result
    except MemoryError:
        errors.append({'line': 1, 'message': 'the code is too complex to parse'})
        return result
    except ValueError as problem:       # null bytes
        errors.append({'line': 1, 'message': clean('the code cannot be parsed: %s' % problem, MESSAGE_MAX)})
        return result
    except Exception as problem:
        errors.append({'line': 1, 'message': 'the code cannot be parsed (%s)' % type(problem).__name__})
        return result

    try:
        strings, shared, functions = collect(tree, errors)
    except (RecursionError, MemoryError):
        errors.append({'line': 1, 'message': 'the strings could not be read'})
        strings, shared, functions = [], set(), True

    # First learn what the functions of the file return (a function that calls another one
    # needs a second look), then read the file for the record. Only while it is cheap.
    returns = {}
    methods = {}
    started = time.time()
    for _ in range(3 if functions else 0):
        before = dict(returns)
        probe = Analyzer(text, cred, [], returns, methods, recording=False)
        probe.shared = shared
        try:
            probe.run(tree)
        except (RecursionError, MemoryError):
            break
        if returns == before or time.time() - started > 2.0:
            break

    analyzer = Analyzer(text, cred, errors, returns, methods)
    analyzer.shared = shared
    try:
        analyzer.run(tree)
    except RecursionError:
        errors.append({'line': 1, 'message': 'the code is nested too deeply to analyse'})
    except MemoryError:
        errors.append({'line': 1, 'message': 'the code is too large to analyse'})

    for value, line in analyzer.folded.values():
        if len(strings) < MAX_STRINGS:
            strings.append({'value': clean(value), 'line': line})
    strings.sort(key=lambda entry: entry['line'])
    calls = analyzer.calls
    calls.sort(key=lambda entry: (entry['line'], entry['order']))
    for call in calls:
        del call['order']
    result['calls'] = calls
    result['strings'] = strings
    del errors[MAX_ERRORS:]
    return result


def run_with_room(function):
    """Runs the analysis on a thread with a large stack, so that deep but honest nesting
    (long chains of calls or operators) can be followed without a crash."""
    box = []

    def target():
        try:
            box.append(function())
        except BaseException as problem:    # reported below, never silently lost
            box.append(problem)

    try:
        import threading
        threading.stack_size(64 * 1024 * 1024)
        sys.setrecursionlimit(12000)
        thread = threading.Thread(target=target)
        thread.start()
        thread.join()
    except (ValueError, RuntimeError, ImportError):
        box[:] = []
        target()
    return box[0] if box else None


def main():
    pattern = sys.argv[1] if len(sys.argv) > 1 else ''
    data = sys.stdin.buffer.read()
    text = data.decode('utf-8', 'replace')
    if text.startswith(chr(0xFEFF)):    # a byte order mark
        text = text[1:]
    result = run_with_room(lambda: analyse(text, pattern))
    if not isinstance(result, dict):
        kind = type(result).__name__ if result is not None else 'no result'
        result = {'version': 1, 'calls': [], 'strings': [], 'encoding': None,
                  'errors': [{'line': 1, 'message': 'the analysis failed (%s)' % kind}]}
    sys.stdout.buffer.write(json.dumps(result).encode('ascii'))
    sys.stdout.buffer.flush()


if __name__ == '__main__':
    main()
