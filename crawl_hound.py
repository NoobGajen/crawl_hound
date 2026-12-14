#!/usr/bin/env python3
"""Download-first JavaScript crawler and offline analyzer for Arch and Debian.

Install: python3 -m pip install -r requirements.txt
Usage: python3 crawl_hound.py --help
"""


def linked_environment():
    """Use the adjacent virtual environment when launched through a symlink."""
    import os
    import sys
    from pathlib import Path

    invocation=Path(sys.argv[0])
    if not invocation.is_symlink():return
    script=Path(__file__).resolve()
    environment=script.parent/'.venv'
    python=environment/'bin'/'python'
    if Path(sys.prefix).resolve()==environment.resolve():return
    if not python.is_file() or not os.access(python,os.X_OK):return
    os.environ.setdefault('CRAWL_HOUND_PROG',invocation.name)
    os.execv(str(python),[str(python),str(script),*sys.argv[1:]])


if __name__=='__main__':
    linked_environment()


__version__ = "0.4.1"


# ================== DISCOVER ==================

"""Conservative discovery: literal imports, HTML assets, and source map links."""

import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlsplit, urlunsplit
from pathlib import PurePosixPath


def normalize(value, base, fragment=False):
    value = value.strip()
    if not value or value.startswith(("javascript:", "data:", "mailto:", "tel:")):
        return None
    try:
        p = urlsplit(urljoin(base, value))
        if p.scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None:
            return None
        port = p.port
        if port==0:return None
        host = httpx.URL(urlunsplit((p.scheme,p.netloc,'/','',''))).raw_host.decode('ascii')
        if ":" in host:
            host = "[" + host + "]"
        if port and (p.scheme, port) not in (("http", 80), ("https", 443)):
            host += ":" + str(port)
        return urlunsplit((p.scheme.lower(), host, p.path or "/", p.query, p.fragment if fragment else ""))
    except (ValueError,httpx.InvalidURL):
        return None


def origin(url):
    p = urlsplit(url)
    return (p.scheme.lower(), p.hostname, p.port or (443 if p.scheme == "https" else 80))


def js_url(url):
    return urlsplit(url).path.lower().endswith((".js", ".mjs", ".cjs"))


class Document:
    def __init__(self, html, url):
        soup = BeautifulSoup(html, "html.parser")
        base = soup.find("base", href=True)
        self.base = (normalize(base["href"], url) if base else None) or url
        self.scripts = {tag["src"] for tag in soup.find_all("script", src=True)}
        self.scripts.update(tag["href"] for tag in soup.find_all("link", href=True)
                            if "modulepreload" in tag.get("rel", []) or tag.get("as") == "script")
        self.links = {tag["href"] for tag in soup.find_all("a", href=True)}
        self.inline = [tag.get_text() for tag in soup.find_all("script") if not tag.get("src")]


IMPORTS = re.compile(
    r'''(?:\b(?:import|export)\s+(?:[^;\n"']{0,160}?\bfrom\s*)?|\bimport\s*\(\s*)["']([^"']+)["']'''
)
JS_LITERALS = re.compile(r'''["']([^"'\s<>]+\.(?:m?js|cjs)(?:\?[^"'\s<>]*)?)["']''')
MAP_LINK = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)")
VITE_DEPS = re.compile(r"__vite__mapDeps.{0,160}?m\.f\s*=\s*\[([^\]]{0,500000})\]", re.DOTALL)


def imports(text, source_url):
    found = set()
    vite_spans = []
    for table in VITE_DEPS.finditer(text):
        vite_spans.append(table.span(1))
        # Vite's table contains build-base-relative paths, rather than paths
        # relative to the current chunk (e.g. assets/x.js inside assets/app.js).
        directory = PurePosixPath(urlsplit(source_url).path).parent.name
        for literal in JS_LITERALS.finditer(table.group(1)):
            value = literal.group(1)
            base = urljoin(source_url, "../") if directory and value.startswith(directory + "/") else source_url
            url = normalize(value, base)
            if url:
                found.add(url)
    for pattern in (IMPORTS,):
        for m in pattern.finditer(text):
            if any(start <= m.start(1) < end for start, end in vite_spans):
                continue
            value = m.group(1)
            # Bare module specifiers require an import map/package resolver.
            if not value.startswith(("./", "../", "/", "http://", "https://")):
                continue
            url = normalize(value, source_url)
            if url:
                found.add(url)
    return found


def sourcemaps(text):
    return MAP_LINK.findall(text)


# ================== NET ==================

"""Bounded HTTPX reads with checked redirects and origin-scoped credentials."""

import time
import zlib
from contextlib import closing
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx



class FetchError(Exception):
    def __init__(self, message, status=None, size=None, content_type=None):
        super().__init__(message)
        self.status = status
        self.size = size
        self.content_type = content_type


def scope_host(value):
    if not isinstance(value,str) or not value or any(char in value for char in '/:@?#[]*\\') or any(char.isspace() for char in value):
        raise ValueError('host allowances must be exact hostnames without a scheme, port or wildcard')
    try:return httpx.URL('http://'+value).raw_host.decode('ascii')
    except httpx.InvalidURL as exc:raise ValueError('invalid host allowance') from exc


class Scope:
    def __init__(self, start, hosts=(), auth_hosts=()):
        self.start = normalize(start,start)
        if not self.start:raise ValueError('scope requires an absolute HTTP(S) URL')
        self.hosts = {urlsplit(self.start).hostname, *(scope_host(host) for host in hosts)}
        self.auth_hosts = {scope_host(host) for host in auth_hosts}

    def allows(self, url):
        normalized=normalize(url,url)
        return bool(normalized) and urlsplit(normalized).hostname in self.hosts

    def credentials(self, url):
        normalized=normalize(url,url)
        if not normalized:return False
        return origin(normalized) == origin(self.start) or (
            urlsplit(normalized).hostname in self.auth_hosts and urlsplit(normalized).scheme == urlsplit(self.start).scheme
        )


@dataclass
class Response:
    url: str
    status: int
    content_type: str
    body: bytes


class Client:
    def __init__(self, scope, timeout=20, retries=2, delay=0.2, max_bytes=16*1024*1024,
                 headers=None, proxy=None, insecure=False, follow_redirects=False, max_redirects=5):
        self.scope = scope
        self.timeout = timeout
        self.retries = retries
        self.delay = delay
        self.max_bytes = max_bytes
        self.headers = headers or {}
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.last_request = 0
        self.deadline = float("inf")
        self.client = httpx.Client(verify=not insecure, proxy=proxy, follow_redirects=False,
                                   timeout=timeout, headers={"User-Agent": "crawl_hound/"+__version__, "Accept-Encoding": "gzip, deflate"})

    def close(self):
        self.client.close()

    def get(self, url):
        for attempt in range(self.retries + 1):
            try:
                return self._get(url)
            except FetchError as exc:
                if exc.status not in (408, 429, 500, 502, 503, 504, None) or attempt == self.retries:
                    raise
                pause = min(2 ** attempt, 8)
                if time.monotonic() + pause >= self.deadline:
                    raise FetchError("runtime limit reached", 0) from exc
                time.sleep(pause)

    def _get(self, url):
        for hop in range(self.max_redirects+1):
            if not self.scope.allows(url):
                raise FetchError("URL outside allowed hosts", 0)
            pause = max(0, self.delay - (time.monotonic() - self.last_request))
            if time.monotonic() + pause >= self.deadline:
                raise FetchError("runtime limit reached", 0)
            time.sleep(pause)
            self.last_request = time.monotonic()
            if self.last_request>=self.deadline:
                raise FetchError('runtime limit reached',0)
            headers = self.headers if self.scope.credentials(url) else {}
            request = self.client.build_request("GET", url, headers=headers,
                timeout=max(.1, min(self.timeout, self.deadline-time.monotonic())))
            if not self.scope.credentials(url):
                request.headers.pop("cookie", None)
            try:
                with closing(self.client.send(request, stream=True)) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        if not self.follow_redirects:
                            raise FetchError('redirect not followed (use -L/--location)', response.status_code)
                        if hop>=self.max_redirects:
                            raise FetchError('too many redirects', response.status_code)
                        location = response.headers.get("location", "")
                        next_url = normalize(location, url)
                        if not location or not next_url:
                            raise FetchError("invalid redirect", response.status_code)
                        url = next_url
                        continue
                    if response.status_code >= 400:
                        raise FetchError("HTTP " + str(response.status_code), response.status_code)
                    encoding = response.headers.get("content-encoding", "identity").lower()
                    if encoding not in ("", "identity", "gzip", "deflate"):
                        raise FetchError("unsupported Content-Encoding: " + encoding, 0)
                    # A consumed HTTPX response has already been decoded.
                    decoder = zlib.decompressobj(31 if encoding == "gzip" else 15) if not response.is_stream_consumed and encoding in ("gzip", "deflate") else None
                    chunks, total, wire = [], 0, 0
                    stream = response.iter_bytes() if response.is_stream_consumed else response.iter_raw(chunk_size=65536)
                    for data in stream:
                        if time.monotonic() >= self.deadline:
                            raise FetchError("runtime limit reached", 0)
                        wire += len(data)
                        if wire > self.max_bytes:
                            raise FetchError("response exceeds --max-bytes", 0)
                        if decoder:
                            data = decoder.decompress(data, self.max_bytes + 1 - total)
                        total += len(data)
                        if total > self.max_bytes:
                            raise FetchError("response exceeds --max-bytes", 0)
                        chunks.append(data)
                    if decoder and (not decoder.eof or decoder.unused_data):
                        raise FetchError("invalid or concatenated compressed response", 0)
                    return Response(url, response.status_code, response.headers.get("content-type", ""), b"".join(chunks))
            except httpx.HTTPError as exc:
                raise FetchError("connection failed (DNS, TLS, timeout, proxy, or interrupted stream)") from exc
            except zlib.error as exc:
                raise FetchError("invalid compressed response", 0) from exc
        raise FetchError("too many redirects", 0)


# ================== STORE ==================

"""Atomic checkpoints and content-addressed local downloads."""

import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def private_output(path, binary=False):
    """Create private output before writing; replace the destination atomically."""
    path = Path(path)
    descriptor, name = tempfile.mkstemp(prefix=path.name+'.', suffix='.tmp', dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(descriptor, 'wb' if binary else 'w', **({} if binary else {'encoding':'utf-8'})) as stream:
            yield stream
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def atomic_json(path, data):
    with private_output(path) as f:
        json.dump(data, f, indent=2, ensure_ascii=True)
        f.write("\n")


def atomic_text(path, text):
    with private_output(path) as stream:
        stream.write(text)


def atomic_bytes(path, body):
    with private_output(path, binary=True) as stream:
        stream.write(body)


def read_limited(path, limit):
    """Bound the actual read, including files that grow after a size check."""
    if not Path(path).is_file():
        raise ValueError('input must be a regular file')
    with Path(path).open('rb') as stream:
        body = stream.read(limit+1)
    if len(body)>limit:
        raise ValueError('file exceeds --max-bytes')
    return body


def canonical_resume_config(config):
    if not isinstance(config,dict):
        raise ValueError('invalid checkpoint configuration')
    result=dict(config)
    if 'url' in result:
        if not isinstance(result['url'],str):raise ValueError('invalid checkpoint URL')
        result['url']=normalize(result['url'],result['url'],fragment=True)
        if not result['url']:raise ValueError('invalid checkpoint URL')
    for key in ('allow_host','auth_host'):
        if key in result:
            if not isinstance(result[key],list) or not all(isinstance(host,str) for host in result[key]):
                raise ValueError('invalid checkpoint host allowances')
            result[key]=sorted({scope_host(host) for host in result[key]})
    return result


def validate_records(records, checkpoint=False):
    if not isinstance(records,list):
        raise ValueError('manifest records must be an array')
    for record in records:
        if not isinstance(record,dict) or not isinstance(record.get('file'),str) or not isinstance(record.get('url'),str):
            raise ValueError('each manifest record needs string file and url fields')
        if record.get('kind') not in ('page','js','map','source'):
            raise ValueError('unsupported manifest record kind')
        if checkpoint and not isinstance(record.get('sha256'),str):
            raise ValueError('checkpoint records must contain content hashes')
        for field in ('document_url','requested_url'):
            if record.get(field) is not None and not isinstance(record[field],str):
                raise ValueError('manifest '+field+' must be a string')
    return records


def validate_observation(item):
    if not isinstance(item,dict) or not all(isinstance(item.get(key),str) for key in ('url','document_url')):
        raise ValueError('observed requests need string url and document_url fields')
    if item.get('method') is not None and not isinstance(item['method'],str):
        raise ValueError('observed request method must be a string')
    for field in ('query_parameters','body_parameters','header_names'):
        values=item.get(field,[])
        if not isinstance(values,list) or not all(isinstance(value,str) for value in values):
            raise ValueError('observed request '+field+' must be an array of strings')
    try:urlsplit(item['url']);urlsplit(item['document_url'])
    except ValueError as exc:raise ValueError('invalid observed request URL') from exc
    return item


class Store:
    def __init__(self, directory, resume=False, config=None):
        self.root = Path(directory).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.downloads = contained_file(self.root, 'downloads')
        self.downloads.mkdir(exist_ok=True, mode=0o700)
        state = self.root / "state.json"
        if not resume and (state.exists() or (self.root / "results.json").exists() or any(self.downloads.iterdir())):
            raise ValueError("output contains a previous run; use --resume or a new --output directory")
        if resume and not state.exists():
            raise ValueError("--resume needs an existing state.json")
        self.state = json.loads(state.read_text()) if resume else {
            "schema_version": 1, "config": config or {}, "queue": [], "done": [],
            "records": [], "errors": [], "observed": [], "edges": [], "limited": False,
        }
        if not isinstance(self.state,dict) or self.state.get("schema_version") != 1:
            raise ValueError("unsupported state schema")
        for key in ('queue','done','records','errors','observed','edges'):
            if not isinstance(self.state.get(key),list):
                raise ValueError('invalid checkpoint field: '+key)
        validate_records(self.state['records'],checkpoint=True)
        for task in self.state['queue']:
            if not isinstance(task,dict) or task.get('kind') not in ('page','js','map') or not isinstance(task.get('url'),str):
                raise ValueError('invalid checkpoint task')
            if any(not isinstance(task.get(key),int) or task[key]<0 for key in ('depth','chunk_depth')):
                raise ValueError('invalid checkpoint task depth')
        if not all(isinstance(item,str) for item in self.state['done']):
            raise ValueError('invalid completed-task list')
        if not all(isinstance(item,dict) for key in ('errors','observed','edges') for item in self.state[key]):
            raise ValueError('invalid checkpoint metadata')
        for item in self.state['observed']:validate_observation(item)
        for item in self.state['errors']:
            if item.get('url') is not None and not isinstance(item['url'],str):
                raise ValueError('invalid checkpoint error URL')
        for item in self.state['edges']:
            if not all(isinstance(item.get(key),str) for key in ('from','to','kind')):
                raise ValueError('invalid checkpoint discovery edge')
        if resume and canonical_resume_config(self.state.get('config')) != canonical_resume_config(config or {}):
            raise ValueError("resume configuration differs; keep URL, scope, depth, browser and source-map options identical")
        self.state["limited"] = False

    def save(self):
        atomic_json(self.root / "manifest.json", {"schema_version": 1, "records": self.state["records"]})
        atomic_json(self.root / "state.json", self.state)

    def put(self, body, url, kind, **metadata):
        digest = hashlib.sha256(body).hexdigest()
        ext = {"page": ".html", "js": ".js", "map": ".map", "source": ".js"}[kind]
        relative = "downloads/" + digest + ext
        path = self.root / relative
        reusable=False
        if path.is_file() and not path.is_symlink():
            try:reusable=hashlib.sha256(read_limited(path,len(body))).hexdigest()==digest
            except (OSError,ValueError):pass
        if not reusable:
            atomic_bytes(path, body)
        record = {"url": url, "kind": kind, "file": relative, "sha256": digest, "bytes": len(body), **metadata}
        if record not in self.state["records"]:
            self.state["records"].append(record)
        return record


def contained_file(root, relative):
    root = Path(root).resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError("manifest file escapes input directory")
    return path


# ================== STRUCTURAL ANALYSIS ==================

import bisect
import ipaddress
from functools import lru_cache


@lru_cache(maxsize=1)
def javascript_language():
    try:
        from tree_sitter import Language
        import tree_sitter_javascript
    except ImportError as exc:
        raise ValueError('syntax analysis needs the updated dependencies: pip install -r requirements.txt') from exc
    return Language(tree_sitter_javascript.language())


def javascript_parser():
    try:
        from tree_sitter import Parser
        return Parser(javascript_language())
    except ImportError as exc:
        raise ValueError('Missing Tree-sitter Python bindings or JavaScript grammar. Activate your virtual environment and run: python3 -m pip install -r requirements.txt') from exc
    except (TypeError, AttributeError) as exc:
        raise ValueError('Incompatible Tree-sitter bindings/grammar. Activate your virtual environment and run: python3 -m pip install --upgrade -r requirements.txt') from exc


def check_analysis_dependencies():
    """Fail before fetching or changing crawl state when dependencies are absent."""
    import importlib
    required={'tree_sitter':'tree-sitter','tree_sitter_javascript':'tree-sitter-javascript',
              'packaging.version':'packaging'}
    if sys.version_info < (3,11):
        required['tomli']='tomli'
    missing=[]
    for module,package in required.items():
        try:
            importlib.import_module(module)
        except ImportError:
            missing.append(package)
    if missing:
        raise ValueError('Missing analysis dependencies: '+', '.join(missing)+'. Activate your virtual environment and run: python3 -m pip install -r requirements.txt')
    javascript_parser()


def decode_js_string(raw):
    """Decode JS string escapes as data, without eval or executing JavaScript."""
    raw = raw[1:-1]
    pattern = re.compile(r'\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\r?\n|.)')
    simple = {'n':'\n', 'r':'\r', 't':'\t', 'b':'\b', 'f':'\f', 'v':'\v', '0':'\0'}
    def replace(m):
        v = m.group()[1:]
        try:
            if v.startswith('u{'):
                return chr(int(v[2:-1], 16))
            if v[:1] in ('u', 'x'):
                return chr(int(v[1:], 16))
        except ValueError:
            return m.group()
        return '' if '\n' in v else simple.get(v, v)
    decoded=pattern.sub(replace, raw)
    # JavaScript escapes encode UTF-16 code units. Join valid surrogate pairs
    # and replace lone surrogates before the result reaches UTF-8 output.
    return decoded.encode('utf-16-le',errors='surrogatepass').decode('utf-16-le',errors='replace')


SCOPE_TYPES = {'program', 'statement_block', 'function_declaration', 'function_expression',
               'arrow_function', 'method_definition', 'catch_clause'}
FUNCTION_TYPES = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition'}
HTTP_METHODS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options'}
AUTH_NAMES = re.compile(r'(?i)(token|password|secret|authorization|session|credential)')
FEATURE_NAMES = re.compile(r'(?i)(isAdmin|isStaff|isPremium|featureFlag|feature[_-]|canExport|permissions?|roles?|debug|development|staging)')


class JSAnalysis:
    """Scope-aware, bounded expression and request inspection. No JS evaluation."""
    def __init__(self, text, emit, deep=False, timeout=10, max_nodes=400000, modules=None, module_url=None):
        self.text, self.data, self.emit, self.deep = text, text.encode('utf-8', errors='replace'), emit, deep
        self.modules,self.module_url,self.overrides=modules,module_url,{}
        self.deadline = time.monotonic() + timeout
        self.tree = javascript_parser().parse(self.data)
        self.nodes, self.bindings, self.parameters, self.scopes = [], {}, {}, {}
        stack = [self.tree.root_node]
        while stack:
            node = stack.pop()
            self.nodes.append(node)
            if len(self.nodes) >= max_nodes or time.monotonic() > self.deadline:
                emit('analysis-limit', 'syntax traversal budget reached', node, 1.0, evidence='analysis-status', severity='info')
                break
            stack.extend(reversed(node.named_children))
        for node in self.nodes:
            if node.type == 'variable_declarator':
                name, value = self.field(node, 'name'), self.field(node, 'value')
                if name and name.type == 'identifier':
                    self.bind(name, value)
            elif node.type in FUNCTION_TYPES:
                if node.type=='function_declaration' and self.field(node,'name'):
                    self.bindings.setdefault((self.scope(node).id,self.raw(self.field(node,'name'))),[]).append((node.start_byte,node))
                params = self.field(node, 'parameters') or self.field(node, 'parameter')
                if params:
                    children = [params] if params.type == 'identifier' else params.named_children
                    for param in children:
                        if param.type == 'identifier':
                            self.bindings.setdefault((node.id, self.raw(param)), []).append((node.start_byte, None))
            elif node.type == 'assignment_expression':
                left = self.field(node, 'left')
                if left and left.type == 'identifier':
                    scope = self.find_binding(left)
                    self.bindings.setdefault((scope, self.raw(left)), []).append((node.start_byte, self.field(node, 'right')))

        if self.modules:self.modules.attach(self,module_url)

    @staticmethod
    def field(node, name):
        return node.child_by_field_name(name) if node else None

    def raw(self, node):
        if isinstance(node,BoundNode):return node.engine.raw(node.node)
        return self.data[node.start_byte:node.end_byte].decode('utf-8', errors='replace') if node else ''

    def scope(self, node):
        p = node.parent
        while p and p.type not in SCOPE_TYPES:
            p = p.parent
        return p or self.tree.root_node

    def scope_chain(self, node):
        p = self.scope(node)
        while p:
            yield p.id
            p = self.scope(p) if p.parent else None

    def find_binding(self, node):
        for scope in self.scope_chain(node):
            if (scope, self.raw(node)) in self.bindings:
                return scope
        return self.scope(node).id

    def bind(self, name, value):
        self.bindings.setdefault((self.scope(name).id, self.raw(name)), []).append((name.start_byte, value))

    def binding(self, node):
        for scope in self.scope_chain(node):
            matches = self.bindings.get((scope, self.raw(node)))
            if matches:
                preceding = [m for m in matches if m[0] <= node.start_byte]
                return max(preceding, key=lambda m:m[0])[1] if preceding else None
        return None

    def resolve(self, node, depth=0, seen=None):
        if isinstance(node,BoundNode):return node.engine.resolve(node.node,depth+1,seen)
        if not node or depth > 12 or time.monotonic() > self.deadline:
            return '${unknown}'
        seen = set() if seen is None else seen
        if node.id in seen:
            return '${' + self.raw(node)[:80] + '}'
        seen = seen | {node.id}
        kind = node.type
        if kind == 'string':
            return decode_js_string(self.raw(node))[:4096]
        if kind == 'number':
            return self.raw(node)
        if kind == 'identifier':
            for scope in self.scope_chain(node):
                if (scope,self.raw(node)) in self.overrides:
                    return self.resolve(self.overrides[(scope,self.raw(node))],depth+1,seen)
            value = self.binding(node)
            external=self.modules.imported(self,node) if self.modules and value is None else None
            return self.resolve(value or external, depth+1, seen) if value or external else '${' + self.raw(node) + '}'
        if kind=='member_expression' and self.modules:
            external=self.modules.imported(self,node)
            if external:return self.resolve(external,depth+1,seen)
        if kind == 'template_string':
            chunks = []
            for child in node.children:
                if child.type == 'string_fragment':
                    chunks.append(self.raw(child))
                elif child.type == 'escape_sequence':
                    chunks.append(decode_js_string('"' + self.raw(child) + '"'))
                elif child.type == 'template_substitution':
                    chunks.append(self.resolve(child.named_children[0], depth+1, seen) if child.named_children else '${unknown}')
            return ''.join(chunks)[:4096]
        if kind == 'binary_expression':
            operator = self.field(node, 'operator')
            if self.raw(operator) == '+':
                return (self.resolve(self.field(node,'left'),depth+1,seen)+self.resolve(self.field(node,'right'),depth+1,seen))[:4096]
        if kind in ('parenthesized_expression', 'await_expression') and node.named_children:
            return self.resolve(node.named_children[0], depth+1, seen)
        if kind == 'call_expression':
            function = self.field(node, 'function')
            args = self.args(node)
            if function and function.type == 'member_expression' and self.raw(self.field(function,'property')) == 'concat':
                return (self.resolve(self.field(function,'object'),depth+1,seen)+''.join(self.resolve(a,depth+1,seen) for a in args))[:4096]
            if self.deep and self.raw(function) in ('atob', 'decodeURIComponent') and args:
                value = self.resolve(args[0], depth+1, seen)
                if '${' not in value and len(value) <= 16384:
                    try:
                        if self.raw(function) == 'atob':
                            return base64.b64decode(value, validate=True).decode('utf-8')[:4096]
                        from urllib.parse import unquote
                        return unquote(value)[:4096]
                    except (ValueError, UnicodeError):
                        pass
        return '${' + self.raw(node)[:120] + '}'

    def args(self, node):
        if isinstance(node,BoundNode):return [BoundNode(node.engine,n) for n in node.engine.args(node.node)]
        args = self.field(node,'arguments')
        return list(args.named_children) if args else []

    def object(self, node, depth=0):
        if depth>8:return {}
        if isinstance(node,BoundNode):
            return {k:(v if isinstance(v,BoundNode) else BoundNode(node.engine,v)) for k,v in node.engine.object(node.node,depth+1).items()}
        if not node or depth > 8:
            return {}
        if node.type == 'identifier':
            return self.object(self.binding(node) or (self.modules.imported(self,node) if self.modules else None), depth+1)
        if node.type != 'object':
            return {}
        result = {}
        for pair in node.named_children:
            if pair.type == 'pair':
                key = self.field(pair,'key')
                name = decode_js_string(self.raw(key)) if key.type == 'string' else self.raw(key)
                result[name] = self.field(pair,'value')
            elif pair.type == 'shorthand_property_identifier':
                result[self.raw(pair)] = pair
        return result

    def client_config(self, node, depth=0):
        if depth>8:return None
        if isinstance(node,BoundNode):
            config=node.engine.client_config(node.node,depth+1)
            return {k:(v if isinstance(v,BoundNode) else BoundNode(node.engine,v)) for k,v in config.items()} if config is not None else None
        if self.modules and node:
            external=self.modules.imported(self,node)
            if external:return self.client_config(external,depth+1)
        if not node or depth > 8:
            return None
        if node.type == 'identifier':
            if self.raw(node) == 'axios' and self.binding(node) is None:
                return {}
            return self.client_config(self.binding(node), depth+1)
        if node.type == 'call_expression':
            fun = self.raw(self.field(node,'function'))
            if fun == 'axios.create':
                args = self.args(node)
                return self.object(args[0]) if args else {}
        return None

    def source_flows(self, node, depth=0, seen=None, budget=None):
        budget=[1000] if budget is None else budget
        if isinstance(node,BoundNode):return node.engine.source_flows(node.node,depth+1,seen,budget)
        if not node or depth > 10 or time.monotonic()>self.deadline:
            return []
        if budget[0]<=0:
            if not getattr(self,'flow_limited',False):
                self.flow_limited=True
                self.emit('analysis-limit','data-flow traversal budget reached',node,1.0,evidence='analysis-status',severity='info')
            return []
        budget[0]-=1
        seen = set() if seen is None else seen
        if node.id in seen:
            return []
        seen = seen | {node.id}
        raw = self.raw(node)
        sources = re.findall(r'\b(?:location\.(?:search|hash|href)|document\.(?:URL|referrer|cookie)|window\.name|\w+\.data)\b', raw)
        if node.type == 'identifier':
            bound = self.binding(node)
            if bound:
                sources += self.source_flows(bound, depth+1, seen,budget)
        elif node.type in ('binary_expression','call_expression','template_string','template_substitution','parenthesized_expression','member_expression'):
            for child in node.named_children[:30]:
                sources += self.source_flows(child,depth+1,seen,budget)
        return sorted(set(sources))

    def request(self, node):
        fun = self.field(node,'function') or self.field(node,'constructor')
        fname, args = self.raw(fun), self.args(node)
        method, target, config, client = None, None, {}, {}
        transport = 'http'
        if fname in ('fetch','window.fetch','globalThis.fetch','WebSocket','EventSource') and args:
            target = args[0]
            config = self.object(args[1]) if len(args)>1 else {}
            method = self.resolve(config['method']).upper() if 'method' in config else 'GET'
            transport = 'websocket' if fname == 'WebSocket' else 'http'
        elif fun and fun.type == 'member_expression':
            action = self.raw(self.field(fun,'property'))
            client = self.client_config(self.field(fun,'object'))
            if client is not None and action in HTTP_METHODS | {'request'}:
                if action == 'request' and args:
                    config = self.object(args[0]); target = config.get('url')
                    method = self.resolve(config['method']).upper() if 'method' in config else None
                elif args:
                    target, method = args[0], action.upper()
                    index = 2 if action in ('post','put','patch') else 1
                    config = self.object(args[index]) if len(args)>index else {}
                    if action in ('post','put','patch') and len(args)>1:
                        config = {**config, 'data': args[1]}
        elif fname == 'axios' and args:
            config = self.object(args[0]); target = config.get('url')
            method = self.resolve(config['method']).upper() if 'method' in config else None
        if target is None:
            if self.modules and fun:self.modules.wrapper(self,node,fun,args)
            return
        value = self.resolve(target)
        merged = {**(client or {}), **config}
        base = self.resolve(merged['baseURL']) if 'baseURL' in merged else None
        if base and not value.startswith(('http://','https://','ws://','wss://')):
            value = base.rstrip('/') + '/' + value.lstrip('/')
        headers = {**self.object((client or {}).get('headers')), **self.object(config.get('headers'))}
        common=self.object(headers.pop('common',None))
        method_headers=self.object(headers.pop((method or '').lower(),None))
        headers={**common,**headers,**method_headers}
        body_node = merged.get('data') or merged.get('body')
        if body_node and body_node.type == 'call_expression' and self.raw(self.field(body_node,'function')) == 'JSON.stringify':
            body_args = self.args(body_node); body_node = body_args[0] if body_args else None
        body_fields = sorted(self.object(body_node))
        query_fields = set(self.object((client or {}).get('params'))) | set(self.object(config.get('params')))
        if '?' in value:
            query_fields.update(part.split('=',1)[0] for part in value.split('?',1)[1].split('&') if part and '${' not in part.split('=',1)[0])
        self.emit('endpoint', value, target, .93, method=method, transport=transport,
            evidence='syntax-request', template='${' in value, base_url=base,
            query_parameters=sorted(query_fields), body_parameters=body_fields, header_names=sorted(headers),
            client=self.raw(self.field(fun,'object')) if fun and fun.type=='member_expression' else fname)
        if self.deep:
            for name, hnode in headers.items():
                if AUTH_NAMES.search(name):
                    self.emit('auth-header', name, hnode, .9, evidence='syntax-review', value_source=self.raw(hnode)[:200] if hnode.type=='identifier' else '<expression>', severity='info')
            flows = self.source_flows(target)
            if flows:
                self.emit('security-review','input influences request URL',target,.7,evidence='bounded-data-flow',sources=flows,sink=fname,severity='medium',confirmed=False)

    def run(self):
        for node in self.nodes:
            if time.monotonic() > self.deadline:
                self.emit('analysis-limit','syntax analysis timeout',node,1.0,evidence='analysis-status',severity='info')
                break
            if node.type in ('string','template_string'):
                value = self.resolve(node)
                if '${' not in value:
                    yield value, node, 'javascript-string'
            if node.type in ('call_expression','new_expression'):
                self.request(node)
                if self.deep:
                    self.review_call(node)
                    function = self.raw(self.field(node,'function'))
                    if function in ('atob','decodeURIComponent'):
                        value = self.resolve(node)
                        if '${' not in value:
                            yield value, node, function
            if node.type == 'pair':
                key, value_node = self.field(node,'key'), self.field(node,'value')
                name = self.raw(key).strip('"\'')
                if name in ('path','route','pathname'):
                    value = self.resolve(value_node)
                    if value.startswith('/'):
                        self.emit('route',value,value_node,.85,evidence='syntax-route',observed=False)
                if self.deep and FEATURE_NAMES.search(name):
                    self.emit('feature',name,key,.65,evidence='syntax-review',severity='info',confirmed=False)
                if self.deep and name in ('clientId','client_id','redirectUri','redirect_uri','issuer','authorizationEndpoint','authorization_endpoint','tokenEndpoint','token_endpoint','jwksUri','audience','responseType','response_type','grantType','codeChallengeMethod','scope'):
                    self.emit('auth-config',name,key,.8,evidence='syntax-review',configured_value=self.resolve(value_node),severity='info')
            if self.deep and node.type == 'assignment_expression':
                left,right=self.field(node,'left'),self.field(node,'right')
                lname=self.raw(left)
                if lname.endswith(('.innerHTML','.outerHTML','.location','.href')) or lname in ('location','document.cookie'):
                    self.sink(node,lname,right)
            if self.deep and node.type in ('if_statement','ternary_expression'):
                condition=self.field(node,'condition')
                if condition and FEATURE_NAMES.search(self.raw(condition)):
                    self.emit('feature','client-side feature/role condition',condition,.65,evidence='syntax-review',condition=self.raw(condition)[:200],severity='info',confirmed=False)

    def sink(self,node,name,value):
        flows=self.source_flows(value)
        self.emit('security-review',name,node,.75 if flows else .5,evidence='bounded-data-flow' if flows else 'syntax-sink',
                  sources=flows,sink=name,severity='medium' if flows else 'info',confirmed=False)

    def review_call(self,node):
        fun=self.field(node,'function') or self.field(node,'constructor')
        name=self.raw(fun);args=self.args(node)
        if name in ('eval','Function','document.write','document.writeln','setTimeout','setInterval') or name.endswith('.insertAdjacentHTML'):
            if args and (name not in ('setTimeout','setInterval') or args[0].type in ('string','template_string')):
                self.sink(node,name,args[-1] if name.endswith('.insertAdjacentHTML') else args[0])
        if re.search(r'(?:localStorage|sessionStorage)\.(?:getItem|setItem)$',name) and args:
            key=self.resolve(args[0])
            self.emit('browser-storage',key,args[0],.9,evidence='syntax-review',operation=name,
                      sensitive_name=bool(AUTH_NAMES.search(key)),severity='medium' if AUTH_NAMES.search(key) else 'info',confirmed=False)
        if name.endswith('.postMessage') or name=='postMessage':
            origin_value=self.resolve(args[1]) if len(args)>1 else '${unspecified}'
            self.emit('messaging','postMessage',node,.9,evidence='syntax-review',target_origin=origin_value,
                      severity='medium' if origin_value=='*' else 'info',confirmed=False)
        if name.endswith('.addEventListener') and args and self.resolve(args[0])=='message':
            handler=args[1] if len(args)>1 else None
            body=self.raw(handler)
            checks=bool(re.search(r'\.origin\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*[^;]{0,80}\.origin',body))
            self.emit('messaging','message handler',node,.7,evidence='syntax-review',origin_check_seen=checks,
                      severity='info' if checks else 'medium',confirmed=False)


# ================== CROSS-FILE MODULES ==================

from collections import OrderedDict


class BoundNode:
    def __init__(self,engine,node):
        self.engine,self.node=engine,node
    def __getattr__(self,name):
        return getattr(self.node,name)
    def child_by_field_name(self,name):
        child=self.node.child_by_field_name(name)
        return BoundNode(self.engine,child) if child else None


def module_reference(specifier,source):
    if urlsplit(source).scheme in ('http','https'):
        return normalize(specifier,source)
    if specifier.startswith(('./','../','/')):
        return str((Path(source).parent/specifier).resolve())
    return None


class ModuleIndex:
    """Recorded ESM modules only; no fetching, eval, or package installation."""
    def __init__(self,root,records,max_bytes=16777216,timeout=10):
        self.units={};self.engines=OrderedDict();self.calls=set();self.timeout=timeout
        self.errors=[]
        for record in records:
            if record.get('kind') not in ('js','source','page'):
                continue
            try:
                path=contained_file(record.get('_root',root),record['file'])
                if path.stat().st_size>max_bytes:continue
                body=read_limited(path,max_bytes);source=record['url']
                self.units[source]={'text':body.decode('utf-8',errors='replace'),'hash':hashlib.sha256(body).hexdigest(),'record':record}
            except (OSError,ValueError) as exc:
                self.errors.append({'file':record['file'],'error':type(exc).__name__})
        self.dependencies={}
        for source,unit in self.units.items():
            self.dependencies[source]=set()
            for match in IMPORTS.finditer(unit['text']):
                target=self.find(match.group(1),source)
                if target:self.dependencies[source].add(target)

    def find(self,specifier,source):
        ref=module_reference(specifier,source)
        if not ref:return None
        for candidate in (ref,ref+'.js',ref+'.mjs',ref+'.ts',ref.rstrip('/')+'/index.js'):
            if candidate in self.units:return candidate
        return None

    def digest(self,source,seen=None):
        # Visit each recorded dependency once; deep graphs must not recurse or
        # repeatedly expand the same shared dependency along every path.
        visited=set() if seen is None else set(seen)
        pending=[source];parts=[]
        while pending:
            current=pending.pop()
            if current in visited:continue
            visited.add(current)
            dependencies=sorted(self.dependencies.get(current,()))
            parts.append([current,self.units.get(current,{}).get('hash',''),dependencies])
            pending.extend(dependencies)
        return hashlib.sha256(json.dumps(sorted(parts),sort_keys=True).encode()).hexdigest()

    def attach(self,engine,source):
        engine.module_url=source;engine.module_imports={};engine.module_exports={}
        for statement in engine.tree.root_node.named_children:
            raw_source=engine.field(statement,'source')
            target=self.find(decode_js_string(engine.raw(raw_source)),source) if raw_source else None
            if statement.type=='import_statement' and target:
                clause=next((n for n in statement.named_children if n.type=='import_clause'),None)
                if not clause:continue
                for child in clause.named_children:
                    if child.type=='identifier':engine.module_imports[engine.raw(child)]=(target,'default')
                    elif child.type=='namespace_import':engine.module_imports[engine.raw(child.named_children[-1])]=(target,'*')
                    elif child.type=='named_imports':
                        for item in child.named_children:
                            name=engine.field(item,'name');alias=engine.field(item,'alias') or name
                            if name:engine.module_imports[engine.raw(alias)]=(target,engine.raw(name))
            if statement.type=='export_statement':
                declaration=engine.field(statement,'declaration')
                value=engine.field(statement,'value')
                if declaration:
                    if declaration.type=='function_declaration':
                        name=engine.field(declaration,'name')
                        if name:engine.module_exports[engine.raw(name)]=declaration
                        if 'default' in engine.raw(statement)[:30]:engine.module_exports['default']=declaration
                    else:
                        for item in declaration.named_children:
                            if item.type=='variable_declarator':
                                name=engine.field(item,'name')
                                if name:engine.module_exports[engine.raw(name)]=engine.field(item,'value')
                elif value:engine.module_exports['default']=value
                for child in statement.named_children:
                    if child.type=='export_clause':
                        for item in child.named_children:
                            name=engine.field(item,'name');alias=engine.field(item,'alias') or name
                            if name:engine.module_exports[engine.raw(alias)]=(target,engine.raw(name)) if target else name
        self.engines[source]=engine;self.engines.move_to_end(source)
        while len(self.engines)>4:self.engines.popitem(last=False)

    def engine(self,source):
        if source in self.engines:
            result=self.engines[source];result.deadline=time.monotonic()+self.timeout;self.engines.move_to_end(source);return result
        unit=self.units.get(source)
        if not unit:return None
        return JSAnalysis(unit['text'],lambda *a,**kw:None,timeout=self.timeout,modules=self,module_url=source)

    def export(self,source,name,seen=None):
        seen=set() if seen is None else seen
        if (source,name) in seen or len(seen)>12:return None
        engine=self.engine(source)
        if not engine:return None
        node=engine.module_exports.get(name)
        if isinstance(node,tuple):return self.export(*node,seen|{(source,name)})
        return BoundNode(engine,node) if node else None

    def imported(self,engine,node):
        if node.type=='identifier':
            if any((scope,engine.raw(node)) in engine.bindings for scope in engine.scope_chain(node)):return None
            ref=engine.module_imports.get(engine.raw(node))
            return self.export(*ref) if ref and ref[1]!='*' else None
        if node.type=='member_expression':
            obj=engine.field(node,'object');prop=engine.field(node,'property')
            if obj and obj.type=='identifier':
                ref=engine.module_imports.get(engine.raw(obj))
                if ref and ref[1]=='*':return self.export(ref[0],engine.raw(prop))
        return None

    def wrapper(self,caller,call,function,args):
        target=self.imported(caller,function)
        if target is None and function and function.type=='identifier':
            bound=caller.binding(function)
            if bound:target=BoundNode(caller,bound)
        depth=0
        while target and target.type=='identifier' and depth<8:
            imported=self.imported(target.engine,target.node)
            bound=target.engine.binding(target.node)
            target=imported or (BoundNode(target.engine,bound) if bound else None);depth+=1
        if not target or target.type not in FUNCTION_TYPES:return
        owner=target.engine;function=target.node;key=(owner.module_url,function.id)
        if key in self.calls or len(self.calls)>=4:return
        self.calls.add(key)
        saved_emit=owner.emit;saved_overrides=owner.overrides;caller_emit=caller.emit
        params=owner.field(function,'parameters') or owner.field(function,'parameter')
        names=[params] if params and params.type=='identifier' else (params.named_children if params else [])
        owner.overrides={**saved_overrides,**{(function.id,owner.raw(param)):BoundNode(caller,arg) for param,arg in zip(names,args) if param.type=='identifier'}}
        def emit(kind,value,node,confidence,**extra):
            caller_emit(kind,value,call,confidence,**{**extra,'evidence':'cross-file-wrapper','imported_from':scrub_url(owner.module_url),
                'implementation_line':node.start_point.row+1})
        owner.emit=emit
        try:
            body=owner.field(function,'body')
            candidates=[]
            if body and body.type=='call_expression':candidates=[body]
            elif body:
                stack=list(reversed(body.named_children));visited=0
                while stack and visited<1000:
                    node=stack.pop();visited+=1
                    if node.type in FUNCTION_TYPES:continue
                    if node.type=='return_statement' and node.named_children:
                        value=node.named_children[0]
                        if value.type=='await_expression' and value.named_children:value=value.named_children[0]
                        if value.type=='call_expression':candidates.append(value)
                    else:stack.extend(reversed(node.named_children))
            for request in candidates[:8]:owner.request(request)
        finally:
            owner.emit=saved_emit;owner.overrides=saved_overrides;self.calls.remove(key)



# ================== RULE PACKS AND INVENTORY ==================

DEFAULT_DATA_DIR = Path(__file__).resolve().parent / 'rules'
RULE_PACK_VERSION = 'builtin-2026-12-02'


def go_regex(pattern):
    """Translate Go's scoped flag switches and POSIX classes to Python syntax."""
    pattern=pattern.replace(r"\z",r"\Z")
    for name, value in {"alnum":"A-Za-z0-9","alpha":"A-Za-z","digit":"0-9","xdigit":"A-Fa-f0-9","lower":"a-z","upper":"A-Z","space":r"\s"}.items():
        pattern=pattern.replace("[:"+name+":]",value)
    result=[];depth=0;pending={};i=0;in_class=False
    while i<len(pattern):
        char=pattern[i]
        if char=="\\" and i+1<len(pattern):
            result.append(pattern[i:i+2]);i+=2;continue
        if char=="[": in_class=True
        elif char=="]": in_class=False
        if not in_class:
            flags=re.match(r"\(\?([ims-]+)\)",pattern[i:])
            if flags:
                result.append("(?"+flags.group(1)+":")
                pending[depth]=pending.get(depth,0)+1
                i+=len(flags.group());continue
            if char=="(": depth+=1
            elif char==")":
                result.append(")"*pending.pop(depth,0));depth-=1
        result.append(char);i+=1
    result.append(")"*pending.pop(0,0))
    return "".join(result)


@lru_cache(maxsize=2)
def imported_rules(path):
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    data = tomllib.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data.get('rules'),list) or not isinstance(data.get('allowlist',{}),dict):
        raise ValueError('invalid Gitleaks rule configuration')
    output, skipped = [], []
    global_allow = data.get('allowlist', {})
    for item in data.get('rules', []):
        if not isinstance(item,dict) or not isinstance(item.get('id'),str):
            raise ValueError('each Gitleaks rule needs a string id')
        if 'regex' not in item and isinstance(item.get('path'),str):
            skipped.append(item['id'])
            continue
        if not isinstance(item.get('regex'),str):
            raise ValueError('each content rule needs a string regex')
        pattern = go_regex(item.get('regex', ''))
        try:
            compiled = re.compile(pattern)
        except re.error:
            skipped.append(item['id'])
            continue
        try:group = int(item.get('secretGroup', 0))
        except (ValueError,TypeError) as exc:raise ValueError('invalid Gitleaks capture group') from exc
        if not group and compiled.groups:
            group = 1
        if not 0<=group<=compiled.groups:raise ValueError('invalid Gitleaks capture group')
        if not isinstance(item.get('allowlists',[]),list) or not isinstance(item.get('allowlist',{}),dict):
            raise ValueError('invalid Gitleaks allowlist')
        output.append({'id':'gitleaks/'+item['id'], 'pattern':pattern, 'group':group,
                       'confidence':.85, 'severity':'medium', 'entropy':item.get('entropy',0),
                       'keywords':item.get('keywords',[]),
                       'allowlists':item.get('allowlists',[]) + ([item['allowlist']] if 'allowlist' in item else []) + ([global_allow] if global_allow else []),
                       'description':item.get('description',''), 'rule_pack':'gitleaks'})
    return output, skipped


def allowed_match(rule, value, match, text):
    for allow in rule.get('allowlists', []):
        if allow.get('condition','OR').upper()=='AND' and any(allow.get(key) for key in ('paths','commits')):
            # An unsupported condition cannot be dropped from an AND group:
            # doing so would suppress findings in unrelated downloaded files.
            continue
        checks = []
        if allow.get('stopwords'):
            checks.append(any(word.lower() in value.lower() for word in allow['stopwords']))
        if allow.get('regexes'):
            target = value if allow.get('regexTarget','secret')=='secret' else (match.group() if allow.get('regexTarget')=='match' else text[text.rfind('\n',0,match.start())+1:text.find('\n',match.end()) if '\n' in text[match.end():] else len(text)])
            found = []
            for pattern in allow['regexes']:
                try:
                    found.append(bool(re.search(go_regex(pattern),target)))
                except re.error:
                    found.append(False)
            checks.append(any(found))
        if checks and (all(checks) if allow.get('condition','OR').upper()=='AND' else any(checks)):
            return True
    return False


@lru_cache(maxsize=2048)
def compiled_rule(pattern):
    return re.compile(pattern)


def secret_matches(text, rules):
    lower = text.lower()
    for rule in rules:
        keywords = rule.get('keywords',[])
        if keywords and not any(k.lower() in lower for k in keywords):
            continue
        for match in compiled_rule(rule['pattern']).finditer(text):
            group = int(rule.get('group',0))
            value = match.group(group)
            if not value or PLACEHOLDER.search(value) or allowed_match(rule,value,match,text):
                continue
            # Google client API keys are identifiers/configuration; report separately.
            if value.startswith('AIza') and len(value)==39:
                yield 'public-config', value, match.start(group), rule
                continue
            threshold = rule.get('entropy',3.2 if rule['id']=='credential-assignment' else 0)
            if threshold and entropy(value)<threshold:
                continue
            if rule['id']=='jwt':
                try:
                    head=value.split('.')[0]
                    json.loads(base64.urlsafe_b64decode(head+'='*(-len(head)%4)))
                except (ValueError,UnicodeError):
                    continue
            yield 'secret', value, match.start(group), rule


EMAIL = re.compile(r'(?<![\w.+-])[A-Za-z0-9.!#$%&*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,63}(?![\w-])')
IPV4 = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
INFRA_URL = re.compile(r'''\b(?:https?|wss?|s3|gs|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|rediss|amqp|amqps)://[^\s"'`<>\\)\]}]{2,2048}''')
GOOGLE_KEY = re.compile(r'\bAIza[A-Za-z0-9_-]{35}\b')


def host_role(host, context='reference'):
    if context=='request':
        return 'api'
    if re.search(r'(?i)(auth|oauth|login|cognito|okta)',host):
        return 'authentication'
    if any(x in host for x in ('.amazonaws.com','.blob.core.windows.net','storage.googleapis.com','.firebaseio.com')):
        return 'storage'
    if re.search(r'(?i)(^|[.-])(dev|stage|staging|test|internal|local)([.-]|$)',host):
        return 'development/internal'
    return 'referenced'


def indicators(text, emit, offset=0, origin_node=None, evidence='literal'):
    def where(n):
        return origin_node if origin_node is not None else offset+n
    credential_ranges=[]
    for url_match in INFRA_URL.finditer(text):
        raw=url_match.group()
        start=raw.find('://')+3
        authority=re.split(r'[/?#]',raw[start:],maxsplit=1)[0]
        if '@' in authority:
            credential_ranges.append((url_match.start()+start,url_match.start()+start+authority.rfind('@')))
    for m in EMAIL.finditer(text):
        if any(start<=m.start()<=end for start,end in credential_ranges):
            continue
        emit('email',m.group(),where(m.start()),.85,evidence=evidence,severity='info')
    for m in IPV4.finditer(text):
        try:
            ip=ipaddress.ip_address(m.group())
        except ValueError:
            continue
        emit('ip-address',str(ip),where(m.start()),.75,evidence=evidence,private=ip.is_private,loopback=ip.is_loopback,severity='info')
    for m in GOOGLE_KEY.finditer(text):
        emit('public-config',m.group(),where(m.start()),.9,evidence=evidence,provider='google',severity='info')
    for m in INFRA_URL.finditer(text):
        value=m.group()
        try:
            p=urlsplit(value);host=p.hostname
        except ValueError:
            continue
        if not host:
            continue
        role=host_role(host)
        emit('domain',host,where(m.start()),.85,evidence=evidence,role=role,severity='info')
        if p.scheme in ('s3','gs') or role=='storage':
            emit('storage-reference',value,where(m.start()),.85,evidence=evidence,severity='info')
        if p.scheme in ('mongodb','mongodb+srv','postgres','postgresql','mysql','redis','rediss','amqp','amqps'):
            emit('connection-string',value,where(m.start()),.95,evidence=evidence,severity='high' if p.password else 'info',sensitive=bool(p.password))
        elif p.username or p.password:
            emit('secret',value,where(m.start()),.95,evidence=evidence,rule='credential-url',severity='high')
        if any(x in host for x in ('hooks.slack.com','discord.com','discordapp.com')) and '/webhooks/' in p.path or host=='hooks.slack.com' and '/services/' in p.path:
            emit('secret',value,where(m.start()),.95,evidence=evidence,rule='secret-webhook',severity='high')


def load_advisories(path):
    if not path:
        return {}
    if not Path(path).is_file():
        raise ValueError('advisory database does not exist: '+str(path))
    if Path(path).stat().st_size>20*1024*1024:
        raise ValueError('advisory database exceeds 20 MiB')
    data=json.loads(read_limited(path,20*1024*1024))
    return validate_advisories(data)


def validate_advisories(data):
    if not isinstance(data,dict):
        raise ValueError('expected a RetireJS JSON advisory database')
    for name,entry in data.items():
        if not isinstance(entry,dict) or not isinstance(entry.get('extractors',{}),dict):
            raise ValueError('invalid advisory library entry: '+str(name))
        if not isinstance(entry.get('vulnerabilities',[]),list) or not all(isinstance(v,dict) for v in entry.get('vulnerabilities',[])):
            raise ValueError('invalid advisory vulnerability list: '+str(name))
        for vulnerability in entry.get('vulnerabilities',[]):
            for field in ('below','atOrAbove','severity'):
                if vulnerability.get(field) is not None and not isinstance(vulnerability[field],str):
                    raise ValueError('invalid advisory '+field+': '+str(name))
        for key in ('filecontent','filename'):
            patterns=entry.get('extractors',{}).get(key,[])
            if not isinstance(patterns,list) or not all(isinstance(p,str) for p in patterns):
                raise ValueError('invalid advisory extractor: '+str(name))
    return data


def dependency_inventory(text, source, emit, database):
    from packaging.version import Version, InvalidVersion
    candidates=[]
    # Library banners and explicit filename versions are inventory evidence.
    for m in re.finditer(r'(?im)(?:^|[/!*\s])(@?[a-z][a-z0-9_.-]{1,60})[ /@v:-]{1,8}(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)',text):
        name=m.group(1).lower()
        if name in {'jquery','react','react-dom','vue','angular','angularjs','lodash','axios','moment','bootstrap','dompurify','handlebars','underscore','backbone'}:
            candidates.append((name,m.group(2),m.start(), 'library-banner'))
    for m in re.finditer(r'([a-z][a-z0-9_.-]*?)[@/-](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)',source):
        candidates.append((m.group(1).lower(),m.group(2),0,'filename-version'))
    for name, entry in database.items():
        extractors=entry.get('extractors',{})
        for target,kind in ((text,'filecontent'),(urlsplit(source).path,'filename')):
            for pattern in extractors.get(kind,[]):
                if '§§version§§' not in pattern:
                    continue
                try:
                    pattern=pattern.replace('§§version§§',r'(?P<detected_version>\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)')
                    for m in re.finditer(pattern,target):
                        candidates.append((name,m.group('detected_version'),m.start() if kind=='filecontent' else 0,'retirejs-'+kind))
                except (re.error,IndexError):
                    continue
    seen=set()
    for name,version,offset,evidence in candidates:
        if (name,version) in seen:
            continue
        seen.add((name,version))
        emit('dependency',name,offset,.85,evidence=evidence,version=version,severity='info')
        try:
            current=Version(version)
        except InvalidVersion:
            continue
        for advisory in database.get(name,{}).get('vulnerabilities',[]):
            try:
                # Require an upper bound; unknown range formats are not guessed.
                if not advisory.get('below') or current>=Version(advisory['below']):
                    continue
                if advisory.get('atOrAbove') and current<Version(advisory['atOrAbove']):
                    continue
            except InvalidVersion:
                continue
            emit('dependency-advisory',name,offset,.8,evidence='version-range-match',version=version,
                 identifiers=advisory.get('identifiers',{}),references=advisory.get('info',[]),
                 severity=advisory.get('severity','unknown'),confirmed=False)


def download_reference(url, limit=20*1024*1024):
    with httpx.Client(timeout=30,follow_redirects=False) as client:
        with client.stream('GET',url,headers={'User-Agent':'crawl_hound-reference-updater/'+__version__}) as response:
            response.raise_for_status()
            chunks,total=[],0
            for chunk in response.iter_bytes():
                total+=len(chunk)
                if total>limit:
                    raise ValueError('reference download too large')
                chunks.append(chunk)
            return b''.join(chunks)


def update_reference(kind, output):
    repo, path, license_path = ('gitleaks/gitleaks','config/gitleaks.toml','LICENSE') if kind=='rules' else ('RetireJS/retire.js','repository/jsrepository.json','LICENSE.md')
    revisions=json.loads(download_reference('https://api.github.com/repos/'+repo+'/commits?path='+path+'&per_page=1'))
    if not isinstance(revisions,list) or not revisions or not isinstance(revisions[0],dict):
        raise ValueError('invalid upstream revision response')
    commit=revisions[0].get('sha')
    if not isinstance(commit,str) or not re.fullmatch('[0-9a-f]{40}',commit):
        raise ValueError('invalid upstream revision')
    base='https://raw.githubusercontent.com/'+repo+'/'+commit+'/'
    body=download_reference(base+path)
    license_body=download_reference(base+license_path)
    notice=download_reference(base+'NOTICE.md') if kind=='advisories' else None
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    target=output/('gitleaks.toml' if kind=='rules' else 'retirejs.json')
    # Validate before replacing an existing snapshot.
    if kind=='rules':
        with tempfile.TemporaryDirectory(prefix='crawl-hound-rules-') as directory:
            candidate=Path(directory)/'gitleaks.toml'
            candidate.write_bytes(body)
            rules,_=imported_rules(str(candidate))
            if not rules:raise ValueError('upstream contains no usable rules')
            validate_rules(rules)
    else:
        validate_advisories(json.loads(body))
    atomic_bytes(target,body)
    if kind=='rules':
        imported_rules.cache_clear()
    if notice:
        atomic_bytes(output/'NOTICE.retirejs',notice)
    atomic_bytes(output/('LICENSE.gitleaks' if kind=='rules' else 'LICENSE.retirejs'),license_body)
    atomic_json(output/(kind+'-metadata.json'),{'repository':'https://github.com/'+repo,'revision':commit,
                'sha256':hashlib.sha256(body).hexdigest(),'file':target.name,'retrieved_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())})
    print('Saved pinned',kind,'snapshot:',target)


# ================== ANALYSIS ==================

"""Offline, evidence-bearing secret and endpoint candidates. Never probes keys."""

import base64
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit



RULES = [
    {"id": "aws-access-key", "pattern": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "confidence": .98, "severity": "high"},
    {"id": "github-token", "pattern": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b", "confidence": .98, "severity": "high"},
    {"id": "stripe-secret", "pattern": r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b", "confidence": .98, "severity": "high"},
    {"id": "slack-token", "pattern": r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b", "confidence": .95, "severity": "high"},
    {"id": "private-key", "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{0,32000}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", "confidence": .99, "severity": "high"},
    {"id": "jwt", "pattern": r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "confidence": .8, "severity": "medium"},
    {"id": "credential-assignment", "pattern": r'''(?i)["']?(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|secret)["']?\s*[:=]\s*["']([^"'\s]{12,256})["']''', "group": 1, "confidence": .65, "severity": "medium"},
]
CODE_REVIEW_KINDS={'security-review','auth-header','auth-config','browser-storage','messaging','feature'}
PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[_-]|dummy|redacted|process\.env|import\.meta)")
LITERAL = r'''(?P<quote>["'`])(?P<literal>[^"'`\n]{1,2048})(?P=quote)'''
CALL = re.compile(r'''\b(fetch|axios\.(get|post|put|patch|delete|head|options)|WebSocket|EventSource)\s*\(\s*''' + LITERAL)
CONFIG = re.compile(r'''\b(url|baseURL|apiUrl|endpoint)\s*:\s*''' + LITERAL)
ABSOLUTE = re.compile(r'''\b(?:https?|wss?)://[^\s"'`<>\\)\]}]{3,2048}''')
ROUTE = re.compile(r'''\bpath\s*:\s*["'](/[^"']*)["']''')
PARAM = re.compile(r'''\b(?:searchParams|URLSearchParams)\.(?:get|has|set|append)\(\s*["']([^"']+)["']''')
GRAPHQL = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_]\w*)\s*(?:\(|\{)")


def entropy(value):
    n = len(value)
    return -sum((count/n) * math.log2(count/n) for count in Counter(value).values()) if n else 0


def scrub_url(url, reveal=False):
    if reveal:
        return url
    try:
        p = urlsplit(url)
        # Query values and fragments commonly carry sessions/tokens.
        query = "&".join(part.split("=", 1)[0] + "=<redacted>" for part in p.query.split("&") if part)
        return urlunsplit((p.scheme, p.netloc.rsplit("@", 1)[-1], p.path, query, ""))
    except ValueError:
        return "<invalid URL>"


def report_url(url,reveal=False,rules=None):
    value=scrub_url(url,reveal)
    if not reveal:
        for kind,secret,_,_ in secret_matches(value,RULES if rules is None else rules):
            if kind=='secret':value=value.replace(secret,'<redacted>')
    return value


def static_asset(value):
    try:
        return urlsplit(value).path.lower().endswith((".js", ".mjs", ".cjs", ".map", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf"))
    except ValueError:
        return False


def load_rules(path=None):
    rules = [dict(rule) for rule in RULES]
    upstream = DEFAULT_DATA_DIR / "gitleaks.toml"
    if upstream.exists():
        rules.extend(dict(rule) for rule in imported_rules(str(upstream))[0])
    if path:
        extra = json.loads(Path(path).read_text())
        if not isinstance(extra, list):
            raise ValueError("rules file must contain a JSON array")
        rules += extra
    return validate_rules(rules)


def validate_rules(rules):
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str) or not isinstance(rule.get("pattern"), str):
            raise ValueError("each rule needs string id and pattern fields")
        if rule["id"] in seen:
            raise ValueError("duplicate rule ID: " + rule["id"])
        seen.add(rule["id"])
        try:
            compiled = re.compile(rule["pattern"])
        except re.error as exc:
            raise ValueError("invalid regular expression in rule " + rule["id"]) from exc
        try:
            group=int(rule.get('group',0))
            confidence=float(rule.get('confidence',.5))
            threshold=float(rule.get('entropy',3.2 if rule['id']=='credential-assignment' else 0))
        except (ValueError,TypeError,OverflowError) as exc:
            raise ValueError('invalid numeric rule settings: '+rule['id']) from exc
        if not 0 <= group <= compiled.groups:
            raise ValueError("invalid capture group in rule " + rule["id"])
        if not math.isfinite(confidence) or not 0 <= confidence <= 1:
            raise ValueError("rule confidence must be between 0 and 1")
        if not math.isfinite(threshold) or threshold<0:
            raise ValueError('rule entropy must be finite and nonnegative')
        if not isinstance(rule.get('keywords',[]),list) or not all(isinstance(word,str) for word in rule.get('keywords',[])):
            raise ValueError('rule keywords must be an array of strings')
        allowlists=rule.get('allowlists',[])
        if not isinstance(allowlists,list) or not all(isinstance(allow,dict) for allow in allowlists):
            raise ValueError('rule allowlists must be an array of objects')
        for allow in allowlists:
            condition=allow.get('condition','OR')
            if not isinstance(condition,str) or condition.upper() not in ('AND','OR'):
                raise ValueError('allowlist condition must be AND or OR')
            if allow.get('regexTarget','secret') not in ('secret','match','line'):
                raise ValueError('invalid allowlist regexTarget')
            for field in ('stopwords','regexes'):
                if not isinstance(allow.get(field,[]),list) or not all(isinstance(value,str) for value in allow.get(field,[])):
                    raise ValueError('allowlist '+field+' must be an array of strings')
        if not isinstance(rule.get('severity','medium'),str) or rule.get('severity','medium') not in SEVERITIES:
            raise ValueError('invalid rule severity')
        rule.update(group=group,confidence=confidence,entropy=threshold)
    return rules


def analyze(text, source, local_file, document_url=None, secrets=True, endpoints=True,
            reveal=False, min_confidence=.5, rules=None, deep=False, analysis_timeout=10,
            advisory_db=None, structural=True, on_finding=None, modules=None):
    findings, sensitive_values = [], set()
    terminal_events=[]
    line_starts = [0] + [m.end() for m in re.finditer('\n',text)]
    active_rules = RULES if rules is None else rules

    def add(kind, value, offset, confidence, **extra):
        sensitive=kind=='secret' or kind=='connection-string' and extra.get('sensitive')
        if sensitive:
            # Presentation filters must not turn off privacy filtering in other
            # findings that happen to reference the same detected value.
            sensitive_values.add(value)
            try:
                password=urlsplit(value).password
                if password:sensitive_values.add(password)
            except ValueError:
                pass
        if kind=='secret' and not secrets:
            return
        if confidence < min_confidence:
            return
        if hasattr(offset,'start_point'):
            line, column, unit = offset.start_point.row+1, offset.start_point.column+1, 'utf8-byte'
        else:
            row = bisect.bisect_right(line_starts,offset)-1
            line, column, unit = row+1, offset-line_starts[row]+1, 'unicode'
        identity_fields=[kind,source,extra.get('rule'),value,extra.get('method'),extra.get('version'),extra.get('identifiers'),extra.get('body_parameters'),extra.get('query_parameters')]
        if kind in CODE_REVIEW_KINDS:identity_fields.append(extra.get('context_fingerprint'))
        identity = json.dumps(identity_fields,sort_keys=True,ensure_ascii=True)
        item = {'id':hashlib.sha256(identity.encode()).hexdigest(),'kind':kind,'value':value,
                'source':scrub_url(source,reveal),'file':local_file,'line':line,'column':column,
                'column_unit':unit,'confidence':confidence,**extra}
        if sensitive:
            item['fingerprint']=hashlib.sha256(value.encode()).hexdigest()
            item['value']=value if reveal else '<redacted>'
        elif kind in ('endpoint','link','storage-reference'):
            item['value']=scrub_url(value,reveal)
        findings.append(item)
        if on_finding is not None:
            terminal_events.append(({**item,'value':value},text))
        if kind=='endpoint':
            try:
                p=urlsplit(value)
                if p.hostname:
                    add('domain',p.hostname,offset,confidence,evidence=extra.get('evidence','request'),role='api',severity='info')
                if document_url and '${' not in value and not value.startswith(('ws:','wss:')):
                    item['resolved_url']=scrub_url(normalize(value,document_url) or value,reveal)
                    item['resolution']='document-relative candidate' if not p.scheme else 'literal'
            except ValueError:
                pass

    def scan_secrets(content, anchor=None, evidence='static'):
        if secrets:
            for kind,value,offset,rule in secret_matches(content,active_rules):
                context=re.search(r'''([A-Za-z_$][\w$-]*)[\"']?\s*[:=]\s*[\"']?$''',content[max(0,offset-120):offset])
                add(kind,value,anchor if anchor is not None else offset,float(rule.get('confidence',.5)),
                    context_name=context.group(1) if context else None,
                    rule=rule['id'],severity='info' if kind=='public-config' else rule.get('severity','medium'),
                    evidence=evidence,rule_pack=rule.get('rule_pack',RULE_PACK_VERSION))

    scan_secrets(text)
    if endpoints:
        indicators(text,add)
        for match in CALL.finditer(text):
            call,method,_,value=match.groups()
            method=method.upper() if method else ('GET' if call in ('WebSocket','EventSource') else None)
            if call=='fetch':
                options=text[match.end():match.end()+300]
                m=re.match(r'''\s*,\s*\{[^}]*?\bmethod\s*:\s*["']([A-Za-z]+)["']''',options)
                method=m.group(1).upper() if m else None
            add('endpoint',value,match.start(4),.9,method=method,evidence='static-call',template='${' in value)
        for match in CONFIG.finditer(text):
            add('endpoint',match.group(3),match.start(3),.7,method=None,evidence='static-config',template='${' in match.group(3))
        for match in ABSOLUTE.finditer(text):
            if not static_asset(match.group()):
                add('link',match.group(),match.start(),.55,method=None,evidence='absolute-literal',template=False)
        for match in ROUTE.finditer(text):
            add('route',match.group(1),match.start(1),.65,evidence='static-route',observed=False)
        for match in PARAM.finditer(text):
            add('parameter',match.group(1),match.start(1),.8,evidence='static')
        for match in GRAPHQL.finditer(text):
            add('graphql-operation',match.group(2),match.start(2),.8,operation=match.group(1),evidence='static')
        dependency_inventory(text,source,add,advisory_db or {})

    if structural and (endpoints or secrets):
        # HTML scripts are parsed separately; positions are translated to the HTML.
        blocks=[(text,0)]
        if text.lstrip().lower().startswith(('<!doctype html','<html','<script')):
            blocks=[(m.group(1),m.start(1)) for m in re.finditer(r'<script\b[^>]*>([\s\S]*?)</script\s*>',text,re.I)]
        for block,start in blocks:
            def emit(kind,value,node,confidence,**extra):
                if not endpoints and kind not in ('analysis-limit','secret','public-config'):
                    return
                if kind in CODE_REVIEW_KINDS and hasattr(node,'text'):
                    extra['context_fingerprint']=hashlib.sha256(node.text).hexdigest()
                if start:
                    char_offset=start+len(block.encode()[:node.start_byte].decode('utf-8',errors='replace')) if hasattr(node,'start_byte') else start+node
                    add(kind,value,char_offset,confidence,**extra)
                else:
                    add(kind,value,node,confidence,**extra)
            engine=JSAnalysis(block,emit,deep,analysis_timeout,modules=modules,module_url=source)
            seen_literals=set()
            for value,node,encoding in engine.run():
                if value in seen_literals:
                    continue
                seen_literals.add(value)
                raw=engine.raw(node)
                literal_anchor=(start+len(block.encode()[:node.start_byte].decode('utf-8',errors='replace'))) if start else node
                parent_line=(bisect.bisect_right(line_starts,literal_anchor) if isinstance(literal_anchor,int) else node.start_point.row+1)
                parent_column=(literal_anchor-line_starts[parent_line-1]+1 if isinstance(literal_anchor,int) else node.start_point.column+1)
                if value!=raw[1:-1] or encoding!='javascript-string':
                    scan_secrets(value,literal_anchor,'decoded-'+encoding)
                    if endpoints:
                        indicators(value,emit,origin_node=node,evidence='decoded-'+encoding)
                if deep and encoding in ('atob','decodeURIComponent'):
                    decoded_events=[]
                    children=analyze(value,source,local_file,document_url,secrets,endpoints,reveal,min_confidence,
                                     active_rules,False,analysis_timeout,advisory_db,structural=False,
                                     on_finding=(lambda finding,content: decoded_events.append((finding,content))) if on_finding is not None else None)
                    for finding,content in decoded_events:
                        finding={**finding,'decoded_line':finding['line'],'line':parent_line,
                                 'column':parent_column,'encoding':encoding,'evidence':'decoded-'+encoding}
                        terminal_events.append((finding,content))
                    for child in children:
                        child['decoded_line']=child['line']; child['line']=parent_line
                        child['column']=parent_column;child['encoding']=encoding
                        child['evidence']='decoded-'+encoding
                        findings.append(child)
                if deep and secrets and len(value)>=24 and len(value)<=256 and '${' not in value and not GOOGLE_KEY.fullmatch(value) and not re.search(r'[/\s.:]',value) and entropy(value)>=4.5:
                    emit('secret',value,node,.5,rule='high-entropy-string',severity='low',evidence='entropy-candidate')

    if not reveal:
        schema_fields={'id','kind','fingerprint','context_fingerprint','rule','rule_pack','severity','evidence',
                       'column_unit','method','transport','resolution','file','original_file'}
        def redact(value):
            if isinstance(value,str):
                for secret in sorted(sensitive_values,key=len,reverse=True):
                    value=value.replace(secret,'<redacted>')
                if value.startswith(('http://','https://','ws://','wss://')) or '?' in value and value.startswith(('/','${')):
                    value=report_url(value,False,active_rules)
                return value
            if isinstance(value,list):
                return [redact(x) for x in value]
            if isinstance(value,dict):
                return {k:v if k in schema_fields else redact(v) for k,v in value.items()}
            return value
        findings=redact(findings)
    syntax_requests=[f for f in findings if f['kind']=='endpoint' and f.get('evidence')=='syntax-request']
    findings=[f for f in findings if not (f.get('evidence')=='static-call' and any(
        other['value']==f['value'] and (f.get('method') is None or other.get('method')==f.get('method')) for other in syntax_requests))]
    if on_finding is not None:
        ids={finding['id'] for finding in findings}
        for finding,content in terminal_events:
            if finding['id'] in ids:
                on_finding(finding,content)
    return findings


# ================== SOURCE MAPS ==================

_B64 = {c:i for i,c in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')}


def map_segments(mappings, limit=200000):
    """Decode source-map v3 VLQ segments; do not evaluate original sources."""
    if not isinstance(mappings,str):
        raise ValueError('source-map mappings must be a string')
    result={}; src=original_line=original_col=0;count=0
    for generated_line,line in enumerate(mappings.split(';')):
        generated_col=0
        for segment in line.split(','):
            if not segment:
                continue
            values=[];value=shift=0
            for char in segment:
                if char not in _B64 or shift>30:
                    raise ValueError('invalid source-map VLQ')
                digit=_B64[char];value+=(digit&31)<<shift
                if digit&32:
                    shift+=5
                else:
                    values.append(-(value>>1) if value&1 else value>>1);value=shift=0
            if shift or len(values) not in (1,4,5):
                raise ValueError('invalid source-map segment')
            generated_col+=values[0]
            if len(values)>=4:
                src+=values[1];original_line+=values[2];original_col+=values[3]
                result.setdefault((src,original_line),[]).append((original_col,generated_line,generated_col))
            count+=1
            if count>=limit:
                return result
    return result


def original_sources(data,url,lookup,root,trail=(),offset=(0,0),max_bytes=16*1024*1024):
    if len(trail)>=8 or url in trail:
        raise ValueError('source-map nesting/cycle limit')
    if not isinstance(data,dict):
        raise ValueError('invalid source map')
    if 'sections' in data:
        if not isinstance(data['sections'],list):
            raise ValueError('source-map sections must be an array')
        for section in data['sections']:
            if not isinstance(section,dict) or not isinstance(section.get('offset',{}),dict):
                raise ValueError('invalid indexed source-map section')
            position=section.get('offset',{})
            line,col=int(position.get('line',0)),int(position.get('column',0))
            if line<0 or col<0:
                raise ValueError('negative source-map section offset')
            combined=(offset[0]+line, col+(offset[1] if line==0 else 0))
            if 'map' in section:
                yield from original_sources(section['map'],url+'#section='+str(line)+':'+str(col),lookup,root,trail+(url,),combined,max_bytes)
            elif section.get('url'):
                if not isinstance(section['url'],str):raise ValueError('source-map section URL must be a string')
                if urlsplit(url).scheme in ('http','https') or urlsplit(section['url']).scheme in ('http','https'):
                    linked=normalize(section['url'],url)
                else:
                    linked=str((Path(url).parent/section['url']).resolve())
                record=lookup.get(linked)
                if not record:
                    raise ValueError('external indexed source map missing locally: crawl with --sourcemaps')
                child=json.loads(read_limited(contained_file(record.get('_root',root),record['file']),max_bytes))
                yield from original_sources(child,linked,lookup,root,trail+(url,),combined,max_bytes)
        return
    locations=map_segments(data.get('mappings',''))
    names=data.get('sources',[]);contents=data.get('sourcesContent',[]) or []
    if not isinstance(names,list) or not isinstance(contents,list):
        raise ValueError('source-map sources and sourcesContent must be arrays')
    for index,name in enumerate(names):
        content=contents[index] if index<len(contents) else None
        if isinstance(content,str):
            yield str(data.get('sourceRoot',''))+str(name),content,locations,index,offset



def scan_records(root, records, **options):
    validate_records(records)
    findings, errors, source_index = [], [], []
    lookup={r.get('url'):r for r in records}
    cache=options.get('cache')
    for record in records:
        started=time.monotonic()
        try:
            if options.get('status'):options['status'].update(description='Analyzing '+terminal_safe(finding_filename(record)))
            path=contained_file(record.get('_root',root),record['file'])
            if path.stat().st_size>options.get('max_bytes',16*1024*1024):
                errors.append({'file':record['file'],'error':'file exceeds --max-bytes'})
                continue
            text=read_limited(path,options.get('max_bytes',16*1024*1024)).decode('utf-8',errors='replace')
            kwargs={k:v for k,v in options.items() if k not in ('max_bytes','extract_dir','progress','cache','status')}
            kwargs['document_url']=record.get('document_url')
            source=record.get('url',str(path))
            before=len(findings)
            if record.get('kind')=='map':
                for name,content,locations,idx,offset in original_sources(json.loads(text),source,lookup,root,max_bytes=options.get('max_bytes',16*1024*1024)):
                    if len(content.encode())>options.get('max_bytes',16*1024*1024):
                        errors.append({'file':record['file'],'error':'embedded source exceeds --max-bytes'})
                        continue
                    source_identity=source+'#section='+str(offset[0])+':'+str(offset[1])+'#source='+name
                    map_kwargs=dict(kwargs)
                    if kwargs.get('on_finding'):
                        callback=kwargs['on_finding']
                        map_kwargs['on_finding']=lambda finding,body:callback({**finding,'source_map_source':name},body)
                    original=analyze(content,source_identity,record['file'],**map_kwargs)
                    source_lines=content.split('\n')
                    extracted=None
                    if options.get('extract_dir'):
                        dest=contained_file(options['extract_dir'],'sources')
                        dest.mkdir(parents=True,exist_ok=True,mode=0o700)
                        digest=hashlib.sha256(source_identity.encode()).hexdigest()
                        suffix=Path(name).suffix
                        suffix=suffix if suffix in ('.js','.ts','.tsx','.jsx','.mjs','.json','.vue') else '.txt'
                        extracted='sources/'+digest+suffix
                        target=Path(options['extract_dir'])/extracted
                        atomic_text(target,content)
                        source_index.append({'source_map':scrub_url(source,kwargs.get('reveal',False)),'source':name,'file':extracted})
                    for finding in original:
                        finding['source_map_source']=name
                        finding['source_map_section_offset']={'line':offset[0],'column':offset[1]}
                        if extracted:
                            finding['original_file']=extracted
                        choices=locations.get((idx,finding['line']-1),[])
                        source_line=source_lines[finding['line']-1] if finding['line']<=len(source_lines) else ''
                        if finding.get('column_unit')=='utf8-byte':
                            prefix=source_line.encode('utf-8')[:finding['column']-1].decode('utf-8',errors='replace')
                        else:
                            prefix=source_line[:finding['column']-1]
                        utf16_column=len(prefix.encode('utf-16-le',errors='replace'))//2
                        candidates=[x for x in choices if x[0]<=utf16_column]
                        if candidates:
                            col,line,gcol=max(candidates,key=lambda x:x[0])
                            finding['generated_location']={'line':line+offset[0]+1,'column':gcol+(offset[1] if line==0 else 0)+1,'precision':'nearest source-map segment'}
                    findings.extend(original)
            else:
                cache_key=cache.key(record,text,kwargs.get('modules')) if cache else None
                cached=cache.read(cache_key) if cache else None
                if cached is not None:
                    current=[{**f,'file':record['file']} for f in cached]
                    cached_terminal(current,text,kwargs.get('on_finding'),kwargs.get('rules',RULES))
                else:
                    current=analyze(text,source,record['file'],**kwargs)
                    if cache:cache.write(cache_key,current)
                findings.extend(current)
            if any(finding['kind']=='analysis-limit' for finding in findings[before:]):
                errors.append({'file':record['file'],'error':'analysis incomplete: traversal budget reached'})
            if options.get('progress'):
                print('Analyzed',record['file'], 'bytes='+str(path.stat().st_size),
                      'findings='+str(len(findings)-before),'seconds='+str(round(time.monotonic()-started,2)),file=sys.stderr)
        except (OSError,ValueError,TypeError) as exc:
            errors.append({'file':record.get('file'),'error':str(exc) if isinstance(exc,ValueError) else type(exc).__name__})
        finally:
            if options.get('status'):options['status'].update(advance=1)
    if options.get('extract_dir'):
        atomic_json(Path(options['extract_dir'])/'source-index.json',source_index)
    return list({f['id']:f for f in findings}.values()), errors


# ================== REPEAT SCANS AND REVIEWS ==================

SEVERITIES={'info':0,'low':1,'medium':2,'high':3,'critical':4}


def stable_finding_id(finding):
    # Bundle names and source lines are deliberately absent from this identity.
    value=finding.get('fingerprint') or finding.get('resolved_url') or finding.get('value')
    if finding['kind'] in ('endpoint','link') and isinstance(value,str):value=scrub_url(value)
    source=urlsplit(finding.get('source',''))
    identity=[finding['kind'],source.hostname or '',None,
              value,finding.get('method'),finding.get('version'),finding.get('identifiers'),
              sorted(finding.get('query_parameters',[])),sorted(finding.get('body_parameters',[]))]
    if finding['kind'] in CODE_REVIEW_KINDS:
        identity.extend([source.path,finding.get('source_map_source'),finding.get('context_fingerprint'),
                         finding.get('sink'),finding.get('sources'),finding.get('operation'),
                         finding.get('condition'),finding.get('target_origin'),finding.get('configured_value')])
    return hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()


def load_review_db(path,missing_ok=True):
    if not path:return {'schema_version':1,'reviews':{}}
    if not Path(path).exists():
        if missing_ok:return {'schema_version':1,'reviews':{}}
        raise ValueError('review database does not exist: '+str(path))
    data=json.loads(Path(path).read_text())
    if not isinstance(data,dict) or data.get('schema_version')!=1 or not isinstance(data.get('reviews'),dict):
        raise ValueError('invalid review database')
    for key,item in data['reviews'].items():
        if not isinstance(item,dict) or item.get('status') not in ('confirmed','false_positive','ignored','unreviewed') or not isinstance(item.get('note',''),str):
            raise ValueError('invalid review state')
    return data


def load_report(path):
    report=json.loads(Path(path).read_text())
    if not isinstance(report,dict) or not isinstance(report.get('findings'),list):
        raise ValueError('report must contain a findings array')
    for finding in report['findings']:
        if not isinstance(finding,dict) or not all(isinstance(finding.get(key),str) for key in ('id','kind','value','source')):
            raise ValueError('invalid finding in report')
        for key in ('query_parameters','body_parameters'):
            values=finding.get(key,[])
            if not isinstance(values,list) or not all(isinstance(value,str) for value in values):
                raise ValueError('invalid finding parameters in report')
        if finding.get('stable_id') is not None and not isinstance(finding['stable_id'],str):
            raise ValueError('invalid stable finding ID in report')
        try:urlsplit(finding['source'])
        except ValueError as exc:raise ValueError('invalid finding source in report') from exc
    return report


def review_command(args):
    report=load_report(args.report)
    matches=[f for f in report['findings'] if args.finding in (f['id'],f.get('stable_id'),stable_finding_id(f))]
    if not matches:raise ValueError('finding ID not present in the report')
    data=load_review_db(args.review_db)
    for finding in matches:
        key=finding.get('stable_id') or stable_finding_id(finding)
        data['reviews'][key]={'status':args.status,'note':args.note or '',
            'updated_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
    args.review_db.parent.mkdir(parents=True,exist_ok=True)
    atomic_json(args.review_db,data)
    print('Saved review:',args.status,'→',args.review_db)
    return 0


class AnalysisCache:
    def __init__(self,directory,profile):
        self.directory=Path(directory).resolve();self.directory.mkdir(parents=True,exist_ok=True,mode=0o700)
        import importlib.metadata
        versions={}
        for name in ('tree-sitter','tree-sitter-javascript','packaging'):
            try:versions[name]=importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:versions[name]='unknown'
        self.profile=[profile,hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),versions]
        self.hits=self.misses=self.write_errors=0

    def key(self,record,text,modules):
        dependencies=modules.digest(record['url']) if modules else ''
        return hashlib.sha256(json.dumps([__version__,self.profile,record['url'],record.get('document_url'),
            hashlib.sha256(text.encode()).hexdigest(),dependencies],sort_keys=True).encode()).hexdigest()

    def read(self,key):
        path=self.directory/(key+'.json')
        try:
            if path.stat().st_size>32*1024*1024:raise ValueError()
            data=json.loads(read_limited(path,32*1024*1024))
            if data.get('key')!=key or not isinstance(data.get('findings'),list):raise ValueError()
            if not all(valid_cached_finding(f) for f in data['findings']):raise ValueError()
            self.hits+=1;return data['findings']
        except (OSError,ValueError,TypeError,AttributeError):
            self.misses+=1;return None

    def write(self,key,findings):
        if any(f['kind']=='analysis-limit' for f in findings):return
        try:
            atomic_json(self.directory/(key+'.json'),{'key':key,'findings':findings})
        except OSError:
            # Cache persistence is optional; keep the completed analysis.
            self.write_errors+=1


def valid_cached_finding(finding):
    if not isinstance(finding,dict):return False
    for key in ('id','kind','value','source','file'):
        if not isinstance(finding.get(key),str):return False
    if not re.fullmatch('[0-9a-f]{64}',finding['id']):return False
    if not finding['kind']:return False
    for key in ('line','column'):
        value=finding.get(key,1)
        if type(value) is not int or value<1:return False
    for key in ('query_parameters','body_parameters','header_names'):
        values=finding.get(key,[])
        if not isinstance(values,list) or not all(isinstance(value,str) for value in values):return False
    for key in ('method','fingerprint','severity','column_unit','encoding','evidence'):
        if finding.get(key) is not None and not isinstance(finding[key],str):return False
    confidence=finding.get('confidence')
    return type(confidence) in (int,float) and math.isfinite(confidence) and 0<=confidence<=1


def cached_terminal(findings,text,callback,rules):
    if not callback:return
    # Recover terminal values from the original local source. Cache files stay redacted.
    lines=text.split('\n')
    for finding in findings:
        item=dict(finding)
        if item.get('fingerprint'):
            target=item['fingerprint'];values=[]
            line=max(1,item.get('line',1))
            column=max(0,item.get('column',1)-1)
            current=lines[line-1] if line<=len(lines) else ''
            if item.get('column_unit')=='utf8-byte':column=len(current.encode()[:column].decode('utf-8',errors='replace'))
            position=sum(len(v)+1 for v in lines[:line-1])+column
            nearby=text[max(0,position-256):position+40000]
            item.pop('decoded_line',None)
            values.extend(value for kind,value,_,_ in secret_matches(nearby,rules) if kind=='secret')
            for match in re.finditer(r'''(["'])(?:\\.|(?!\1).)*?\1''',nearby):
                decoded=decode_js_string(match.group())
                values.extend(value for kind,value,_,_ in secret_matches(decoded,rules) if kind=='secret')
                try:
                    payload=base64.b64decode(decoded,validate=True).decode('utf-8')
                    values.extend(value for kind,value,_,_ in secret_matches(payload,rules) if kind=='secret')
                except (ValueError,UnicodeError):pass
            for value in values:
                if hashlib.sha256(value.encode()).hexdigest()==target:item['value']=value;break
        callback(item,text)


def comparison_summary(findings,previous):
    current={f.get('stable_id') or stable_finding_id(f) for f in findings}
    old={f.get('stable_id') or stable_finding_id(f) for f in previous}
    return {'new':len(current-old),'unchanged':len(current&old),'removed':len(old-current)}


def ci_failure(findings,kinds,minimum):
    return any((not kinds or f['kind'] in kinds) and
        (minimum is None or SEVERITIES.get(f.get('severity','info'),0)>=SEVERITIES[minimum])
        for f in findings if f.get('review',{}).get('status') not in ('false_positive','ignored')) if kinds or minimum else False


# ================== GRAPH AND CI EXPORTS ==================


def request_graph(directory,records,findings,discovery=(),observations=(),max_bytes=16*1024*1024,rules=None,reveal=False):
    nodes={};edges={}
    def node(kind,value,**fields):
        value=report_url(value,reveal,rules)
        key=hashlib.sha256((kind+':'+value).encode()).hexdigest()[:24]
        nodes.setdefault(key,{'id':key,'kind':kind,'value':value})
        nodes[key].update(fields)
        return key
    def edge(left,right,kind,**fields):
        key=(left,right,kind,fields.get('method'))
        edges[key]={'from':left,'to':right,'kind':kind,**fields}
    for record in records:
        source=node(record['kind'],record['url'],file=record['file'])
        if record.get('document_url') and record['kind']!='page':
            edge(node('page',record['document_url']),source,'loads')
        if record['kind']=='js':
            try:text=read_limited(contained_file(record.get('_root',directory),record['file']),max_bytes).decode('utf-8',errors='replace')
            except (OSError,ValueError):continue
            targets=set(imports(text,record['url']))
            targets.update(target for m in IMPORTS.finditer(text) if (target:=module_reference(m.group(1),record['url'])))
            for target in targets:
                edge(source,node('js',target),'imports')
    for item in discovery:
        if item.get('from') and item.get('to'):
            left=next((n['id'] for n in nodes.values() if n['value']==report_url(item['from'],reveal,rules)),None) or node('page',item['from'])
            edge(left,node('page' if item.get('kind')=='page' else item.get('kind','js'),item['to']),'discovers')
    for finding in findings:
        if finding['kind']!='endpoint':continue
        endpoint=node('endpoint',finding.get('resolved_url') or finding['value'])
        source=next((n['id'] for n in nodes.values() if n['value']==finding.get('source')),None) or node('source',finding.get('source','unknown'))
        edge(source,endpoint,'request',method=finding.get('method'),line=finding.get('line'),evidence=finding.get('evidence'))
        if finding.get('imported_from'):
            implementation=node('js',finding['imported_from'])
            edge(source,implementation,'calls-wrapper',line=finding.get('line'))
            edge(implementation,endpoint,'implements-request',line=finding.get('implementation_line'),method=finding.get('method'))
    for item in observations:
        edge(node('page',item['document_url']),node('endpoint',item['url']),'observed-request',method=item.get('method'))
    graph={'schema_version':1,'nodes':list(nodes.values()),'edges':list(edges.values())}
    atomic_json(Path(directory)/'request-graph.json',graph)
    def quoted(value):return json.dumps(value,ensure_ascii=True)
    lines=['digraph requests {','  rankdir=LR;']
    for item in graph['nodes']:lines.append(f"  {quoted(item['id'])} [label={quoted(item['kind']+': '+item['value'])}];")
    for item in graph['edges']:lines.append(f"  {quoted(item['from'])} -> {quoted(item['to'])} [label={quoted(item['kind'])}];")
    atomic_text(Path(directory)/'request-graph.dot','\n'.join(lines)+'\n}')
    return graph


def sarif_export(directory,findings,root,records):
    rules={};results=[]
    for finding in findings:
        rule=finding.get('rule') or finding['kind']
        rules.setdefault(rule,{'id':rule,'shortDescription':{'text':rule}})
        level='error' if finding.get('severity') in ('high','critical') else 'warning' if finding.get('severity')=='medium' else 'note'
        result={'ruleId':rule,'level':level,'message':{'text':finding['kind']+': '+str(finding['value'])},
                'partialFingerprints':{'jscrawl/stable/v1':finding.get('stable_id') or stable_finding_id(finding)}}
        local=None
        if finding.get('original_file'):local=Path(directory)/finding['original_file']
        elif finding.get('file'):
            record=next((r for r in records if r['file']==finding['file']),None)
            local=Path(record.get('_root',root) if record else root)/finding['file']
        if local:
            region={'startLine':max(1,finding.get('line',1))}
            result['locations']=[{'physicalLocation':{'artifactLocation':{'uri':local.resolve().as_uri()},'region':region}}]
        results.append(result)
    data={'version':'2.1.0','$schema':'https://json.schemastore.org/sarif-2.1.0.json',
        'runs':[{'tool':{'driver':{'name':'crawl_hound','version':__version__,'rules':list(rules.values())}},'results':results}]}
    atomic_json(Path(directory)/'results.sarif',data)


# ================== READABLE SOURCE VIEW ==================


def token_leaves(text,limit=250000):
    tree=javascript_parser().parse(text.encode());result=[];stack=[tree.root_node]
    while stack:
        node=stack.pop()
        if len(result)>=limit:return []
        if not node.children:
            result.append((node.type,node.text,node.start_byte,node.start_point.row+1))
        else:stack.extend(reversed(node.children))
    return result


def readable_sources(directory,root,records,findings,max_bytes=16*1024*1024):
    try:import jsbeautifier
    except ImportError as exc:raise ValueError('readable source needs: pip install -r requirements.txt') from exc
    import html
    destination=contained_file(directory,'readable');destination.mkdir(exist_ok=True,mode=0o700)
    index=[];links=[]
    for record in records:
        if record['kind'] not in ('js','source'):continue
        try:
            path=contained_file(record.get('_root',root),record['file'])
            text=read_limited(path,max_bytes).decode('utf-8',errors='replace')
        except (OSError,ValueError):continue
        formatted=jsbeautifier.beautify(text)
        digest=hashlib.sha256(text.encode()).hexdigest();name=digest+'.js'
        atomic_text(destination/name,formatted)
        original_tokens=token_leaves(text);pretty_tokens=token_leaves(formatted)
        mapped=bool(original_tokens) and [(x[0],x[1]) for x in original_tokens]==[(x[0],x[1]) for x in pretty_tokens]
        positions=[t[2] for t in original_tokens];mappings={}
        relevant=[f for f in findings if f.get('file')==record['file'] and f.get('line') and not f.get('source_map_source')]
        starts=[0]+[m.end() for m in re.finditer(b'\n',text.encode())]
        source_lines=text.split('\n')
        for finding in relevant:
            line=min(finding['line'],len(starts));column=finding.get('column',1)-1
            source_line=source_lines[line-1]
            if finding.get('column_unit')!='utf8-byte':column=len(source_line[:column].encode())
            offset=starts[line-1]+column
            token=min(max(0,bisect.bisect_right(positions,offset)-1),len(positions)-1) if positions else 0
            if mapped:mappings[finding['id']]=pretty_tokens[token][3]
        item={'url':scrub_url(record['url']),'original_file':record['file'],'formatted_file':'readable/'+name,
              'token_mapping_verified':mapped,'finding_lines':mappings}
        index.append(item)
        def lines(content,prefix):
            return '\n'.join(f'<span id="{prefix}{n}"><a href="#{prefix}{n}">{n:6}</a> {html.escape(line)}</span>' for n,line in enumerate(content.split('\n'),1))
        navigation=''.join('<li><a href="#'+('p'+str(mappings[f['id']]) if f['id'] in mappings else 'o'+str(f['line']))+'">'+html.escape(f['kind']+' — original line '+str(f['line']))+'</a></li>' for f in relevant)
        body='<!doctype html><meta charset="utf-8"><title>Readable JavaScript</title><style>body{font:14px monospace;background:#111;color:#ddd}a{color:#7bc}pre{overflow:auto}span:target{background:#453}summary{cursor:pointer}</style><h1>'+html.escape(download_name(record['url']))+'</h1><p>Locations refer to original source. Formatted anchors are available only when token sequences match.</p><ul>'+navigation+'</ul><h2>Formatted</h2><pre>'+lines(formatted,'p')+'</pre><details><summary>Original source</summary><pre>'+lines(text,'o')+'</pre></details>'
        atomic_text(destination/(digest+'.html'),body)
        links.append('<li><a href="readable/'+digest+'.html">'+html.escape(scrub_url(record['url']))+'</a></li>')
    atomic_json(Path(directory)/'source-view-index.json',index)
    atomic_text(Path(directory)/'source-view.html','<!doctype html><meta charset="utf-8"><title>JavaScript sources</title><h1>Readable source files</h1><ul>'+''.join(links)+'</ul>')


# ================== TERMINAL FINDINGS ==================


def terminal_safe(value):
    # Source files can contain terminal escape sequences; render them as text.
    return ''.join(char if char.isprintable() else ' ' if char in '\r\n\t' else f'\\x{ord(char):02x}' for char in str(value))


def finding_filename(item):
    if item.get('source_map_source'):
        return item['source_map_source']
    source=item.get('source') or item.get('url') or ''
    parsed=urlsplit(source)
    if parsed.scheme in ('http','https'):
        name=parsed.path.rsplit('/',1)[-1]
        if name:return name
        suffix=Path(item.get('file') or '').suffix
        return 'index'+(suffix or '.html')
    return Path(item.get('file') or parsed.path or 'observed request').name


class TerminalProgress:
    """Transient interactive progress; redirected output remains ordinary text."""
    def __init__(self,description,total=None,enabled=True,no_color=False):
        self.display=None
        if not enabled or not sys.stderr.isatty() or not sys.stdout.isatty():return
        try:
            from rich.console import Console
            from rich.progress import Progress,SpinnerColumn,TextColumn,BarColumn,MofNCompleteColumn,TimeElapsedColumn
        except ImportError:return
        self.display=Progress(SpinnerColumn(),TextColumn('{task.description}',markup=False),BarColumn(),
                              MofNCompleteColumn(),TimeElapsedColumn(),console=Console(stderr=True,no_color=no_color or 'NO_COLOR' in os.environ),
                              transient=True)
        self.task=self.display.add_task(description,total=total)

    def __enter__(self):
        if self.display:self.display.start()
        return self

    def update(self,**kwargs):
        if self.display:self.display.update(self.task,**kwargs)

    def __exit__(self,*exc):
        if self.display:self.display.stop()


class TerminalFindings:
    """Keep short display excerpts outside reports; reports retain redaction."""
    def __init__(self,no_color=False):
        self.no_color=no_color
        self.events=[]
        self.cached_text=None
        self.cached_lines=[]

    def capture(self,finding,text):
        if self.cached_text is not text:
            self.cached_text=text
            self.cached_lines=text.split('\n')
        line=finding.get('decoded_line',finding.get('line',1))
        source_line=self.cached_lines[line-1] if 0<line<=len(self.cached_lines) else ''
        value=str(finding.get('value',''))
        first=value.split('\n',1)[0]
        position=source_line.find(first) if first else -1
        literal_match=position>=0
        if not literal_match:
            column=max(0,finding.get('column',1)-1)
            position=(len(source_line.encode()[:column].decode('utf-8',errors='replace'))
                      if finding.get('column_unit')=='utf8-byte' else column)
        start=max(0,position-50)
        width=max(160,min(512,len(first)+80))
        excerpt=('…' if start else '')+source_line[start:start+width]
        if start+width<len(source_line):
            excerpt+='…'
        display={k:finding.get(k) for k in ('id','kind','source','file','line','rule','method','fingerprint','source_map_source','encoding')}
        if not display['encoding'] and str(finding.get('evidence','')).startswith('decoded-'):
            display['encoding']=finding['evidence'][len('decoded-'):]
        visible_match=source_line[position:min(position+len(first),start+width)] if literal_match else first
        display.update({'value':terminal_safe(value),'excerpt':terminal_safe(excerpt),'highlight':terminal_safe(visible_match),
                        'literal_match':literal_match,'decoded':str(finding.get('evidence','')).startswith('decoded-')})
        self.events.append(display)

    def render(self,findings):
        valid={f['id'] for f in findings}
        colored=sys.stdout.isatty() and not self.no_color and 'NO_COLOR' not in os.environ
        def line_number(value):
            text=str(value)
            return '\033[38;2;136;136;136m'+text+'\033[0m' if colored else text
        groups={}
        for item in self.events:
            if item['id'] not in valid:continue
            sensitive=item['kind']=='secret' or item['kind']=='connection-string' and item['fingerprint']
            key=(item['source'],item['file'],item['source_map_source'],item['kind'],
                 item['fingerprint'] or item['value'],item['method'],
                 item['encoding'] if sensitive else None)
            group=groups.setdefault(key,[])
            if not any(previous['line']==item['line'] for previous in group):group.append(item)
        names={}
        for group in groups.values():
            item=group[0]
            names.setdefault(finding_filename(item),set()).add((item['source'],item['file'],item['source_map_source']))
        printed=False
        for group in groups.values():
            group.sort(key=lambda item:item['line'] or 0)
            item=group[0]
            if not printed:
                print('\nFindings:',flush=True);printed=True
            source=finding_filename(item)
            if len(names[source])>1:
                parsed=urlsplit(item['source'] or '')
                if parsed.scheme in ('http','https') and not item['source_map_source']:
                    source=parsed.netloc+parsed.path+(source if parsed.path.endswith('/') or not parsed.path else '')
                else:
                    source=scrub_url(item['source'] or item['file'])+(' → '+item['source_map_source'] if item['source_map_source'] else '')
            location=terminal_safe(source)+''.join(':'+line_number(event['line']) for event in group if event['line'])
            label='SECRET CANDIDATE' if item['kind']=='secret' else item['kind'].upper()
            if colored:
                label='\033[1;31m'+label+'\033[0m' if item['kind']=='secret' else '\033[1;36m'+label+'\033[0m'
            sensitive=item['kind']=='secret' or item['kind']=='connection-string' and item['fingerprint']
            if sensitive:
                print(f'[{label}] {location}'+(' — '+terminal_safe(item['rule']) if item['rule'] else ''),flush=True)
                for event in group:
                    excerpt=event['excerpt']
                    if colored and event['highlight'] and event['literal_match']:
                        excerpt=excerpt.replace(event['highlight'],'\033[1;31m'+event['highlight']+'\033[0m')
                    print(f"  {line_number(event['line'])} | {excerpt}",flush=True)
                if item['decoded'] and not item['literal_match']:
                    decoded=item['value']
                    if colored:
                        decoded='\033[1;31m'+decoded+'\033[0m'
                    print('     decoded value: '+decoded,flush=True)
                if item.get('encoding'):
                    print('     decoded '+terminal_safe(item['encoding'])+' content at this source line',flush=True)
            else:
                method=(item['method']+' ') if item['method'] else ''
                print(f"[{label}] {location} — {terminal_safe(method)}{item['value']}",flush=True)
        self.events.clear()
        self.cached_text=None
        self.cached_lines=[]



def request_exports(directory, findings):
    requests=[f for f in findings if f['kind']=='endpoint']
    atomic_json(directory/'requests.json',requests)
    paths={}
    for request in requests:
        if request.get('transport')=='websocket':continue
        method=(request.get('method') or '').lower()
        if method not in HTTP_METHODS:
            continue
        value=request.get('resolved_url') or request['value']
        try:
            url=urlsplit(value)
        except ValueError:
            continue
        if url.scheme not in ('','http','https'):continue
        if '${' in url.netloc:
            continue
        path=url.path
        if not path.startswith('/'):
            continue
        names=[]
        def variable(match):
            name=re.sub(r'\W','_',match.group(1)) or 'parameter'
            names.append(name)
            return '{'+name+'}'
        path=re.sub(r'\$\{([^}]+)\}',variable,path)
        parameters=[{'name':name,'in':'path','required':True,'schema':{}} for name in sorted(set(names))]
        parameters += [{'name':name,'in':'query','schema':{}} for name in request.get('query_parameters',[])]
        parameters += [{'name':name,'in':'header','schema':{}} for name in request.get('header_names',[]) if name.lower() not in ('cookie','authorization','host','content-length')]
        operation={'responses':{'default':{'description':'Discovered request; response schema unknown'}},
                   'parameters':parameters,'x-jscrawl-evidence':request.get('evidence'),'x-jscrawl-confirmed':False}
        if url.scheme and url.netloc:
            operation['servers']=[{'url':url.scheme+'://'+url.netloc}]
        if request.get('body_parameters'):
            operation['requestBody']={'content':{'application/json':{'schema':{'type':'object','properties':{name:{} for name in request['body_parameters']}}}}}
        current=paths.setdefault(path,{})
        old=current.get(method)
        if old:
            params={(p['in'],p['name']):p for p in old.get('parameters',[])+parameters}
            operation['parameters']=[params[key] for key in sorted(params)]
            servers={server['url']:server for server in old.get('servers',[])+operation.get('servers',[])}
            if servers:operation['servers']=[servers[key] for key in sorted(servers)]
            if 'requestBody' in old:
                if 'requestBody' not in operation:
                    operation['requestBody']=old['requestBody']
                else:
                    old_properties=old['requestBody']['content']['application/json']['schema']['properties']
                    new_schema=operation['requestBody']['content']['application/json']['schema']
                    new_schema['properties']={**old_properties,**new_schema['properties']}
        current[method]=operation
    atomic_json(directory/'openapi.json',{'openapi':'3.0.3','info':{'title':'Discovered JavaScript request candidates','version':__version__},'paths':paths})


def annotate_findings(findings, observations, records, browser_executed=False):
    observed=set()
    for item in observations:
        try:
            p=urlsplit(item['url']); observed.add((p.scheme,p.netloc,p.path,item.get('method')))
        except ValueError:
            continue
    pages={urlsplit(r.get('requested_url',r['url'])).path for r in records if r.get('kind')=='page'}
    for finding in findings:
        if finding['kind']=='endpoint':
            try:
                p=urlsplit(finding.get('resolved_url') or finding['value'])
            except ValueError:
                finding['observed_during_session']=None
                continue
            comparable=bool(p.scheme and p.netloc and '${' not in finding['value'])
            finding['observed_during_session']=(any((p.scheme,p.netloc,p.path,m) in observed for m in (finding.get('method'),None)) if comparable else None) if browser_executed else None
            finding['feature_areas']=[word for word in ('admin','auth','login','upload','export','billing','payment','account','user','graphql') if word in p.path.lower()]
        elif finding['kind']=='route':
            finding['observed_during_session']=finding['value'] in pages if browser_executed else None



def write_report(directory, findings, errors, records, reveal=False, ignore=None, previous=None, metadata=None,
                 review_db=None,include_reviewed=False):
    suppressed = set()
    if ignore:
        suppressed = {x.strip() for x in Path(ignore).read_text().splitlines() if x.strip() and not x.startswith("#")}
    reviews=load_review_db(review_db,missing_ok=False)['reviews']
    findings=[dict(f,stable_id=stable_finding_id(f)) for f in findings]
    for finding in findings:
        finding['review']=reviews.get(finding['stable_id'],{'status':'unreviewed','note':''})
    findings = [f for f in findings if f["id"] not in suppressed and f['stable_id'] not in suppressed and f.get("fingerprint") not in suppressed and f.get("rule") not in suppressed]
    if not include_reviewed:
        findings=[f for f in findings if f['review']['status'] not in ('false_positive','ignored')]
    comparison=None
    if previous:
        old_findings=load_report(previous)['findings']
        comparison=comparison_summary(findings,old_findings)
        old={f.get('stable_id') or stable_finding_id(f) for f in old_findings}
        findings=[f for f in findings if f['stable_id'] not in old]
    findings.sort(key=lambda f: (f["kind"], f["source"], f.get("line", 0), f["id"]))
    counts = dict(Counter(f["kind"] for f in findings))
    report = {"schema_version": 1, "counts": counts, "findings": findings, "errors": errors,
              "files": len(records), **(metadata or {})}
    if comparison is not None:report['comparison']=comparison
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_json(directory / "results.json", report)
    for kind, filename in (("endpoint","endpoints.txt"),("email","emails.txt"),("domain","domains.txt"),("ip-address","ip_addresses.txt"),("route","routes.txt"),("storage-reference","storage_references.txt")):
        values=sorted({f["value"] for f in findings if f["kind"]==kind})
        target=directory/filename
        atomic_text(target,"".join(value+"\n" for value in values))
    api_hosts=sorted({f["value"] for f in findings if f["kind"]=="domain" and f.get("role")=="api"})
    atomic_text(directory/"api_domains.txt","".join(host+"\n" for host in api_hosts))
    atomic_json(directory/"dependencies.json",[f for f in findings if f["kind"] in ("dependency","dependency-advisory")])
    atomic_json(directory/"reviews.json",[f for f in findings if f["kind"] in CODE_REVIEW_KINDS])
    request_exports(directory,findings)
    return report


# ================== BROWSER ==================

"""Optional bounded browser observation; does not click or submit forms."""

import json
import time
from pathlib import Path
from urllib.parse import urlsplit



class Browser:
    def __init__(self, crawler):
        self.c = crawler
        self.pw = self.browser = self.context = None
        self.task = None
        self.pending = []
        self.seen = set()
        self.observed = set()
        self.bridged_cookies=set()
        self.last = 0

    def copy_cookie(self,cookie):
        """Preserve browser cookie restrictions when sharing with HTTPX."""
        from http.cookiejar import Cookie
        expires=cookie.get('expires',-1)
        expires=int(expires) if isinstance(expires,(int,float)) and math.isfinite(expires) and expires>=0 else None
        domain=cookie['domain']
        self.bridged_cookies.add((domain,cookie.get('path','/'),cookie['name']))
        self.c.client.client.cookies.jar.set_cookie(Cookie(
            version=0,name=cookie['name'],value=cookie['value'],port=None,port_specified=False,
            domain=domain,domain_specified=True,domain_initial_dot=domain.startswith('.'),
            path=cookie.get('path','/'),path_specified=True,secure=bool(cookie.get('secure',False)),
            expires=expires,discard=expires is None,comment=None,comment_url=None,
            rest={'HttpOnly':None} if cookie.get('httpOnly') else {},rfc2109=False))

    def sync_cookies(self,cookies):
        allowed={urlsplit(self.c.client.scope.start).hostname,*self.c.client.scope.auth_hosts}
        selected=[{**cookie,'domain':cookie['domain'].lstrip('.')} for cookie in cookies
                  if cookie['domain'].lstrip('.') in allowed]
        current={(cookie['domain'],cookie.get('path','/'),cookie['name']) for cookie in selected}
        for domain,path,name in self.bridged_cookies-current:
            try:self.c.client.client.cookies.jar.clear(domain,path,name)
            except KeyError:pass
        self.bridged_cookies=current
        for cookie in selected:self.copy_cookie(cookie)

    def start(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise ValueError('browser mode needs: pip install -r requirements.txt && python -m playwright install chromium') from exc
        try:
            self.pw = sync_playwright().start()
            launch = {"headless": True}
            if self.c.args.browser_executable:
                launch["executable_path"] = self.c.args.browser_executable
            if self.c.args.proxy:
                launch["proxy"] = {"server": self.c.args.proxy}
            self.browser = self.pw.chromium.launch(**launch)
            options = {"ignore_https_errors": self.c.args.insecure, "service_workers": "block"}
            if self.c.args.storage_state:
                state = json.loads(Path(self.c.args.storage_state).read_text(encoding="utf-8"))
                allowed = self.c.client.scope
                state["origins"] = [o for o in state.get("origins", []) if allowed.credentials(o["origin"])]
                # Narrow broad-domain session cookies to explicit credential hosts.
                narrowed = []
                for cookie in state.get("cookies", []):
                    domain = cookie.get("domain", "").lstrip(".")
                    for host in {urlsplit(allowed.start).hostname, *allowed.auth_hosts}:
                        if host == domain or (cookie.get("domain", "").startswith(".") and host.endswith("." + domain)):
                            narrowed.append({**cookie, "domain": host})
                state["cookies"] = narrowed
                options["storage_state"] = state
                for cookie in state["cookies"]:
                    self.copy_cookie(cookie)
            self.context = self.browser.new_context(**options)
            self.context.set_default_timeout(self.c.args.timeout * 1000)
            self.context.route("**/*", self.route)
            self.context.route_web_socket("**/*", self.websocket)
            self.context.on("requestfinished", lambda req: self.pending.append(req) if req.resource_type == "script" else None)
            self.context.on('requestfailed',self.failed_request)
            self.context.on("request", self.observe)
        except Exception as exc:
            self.close()
            raise ValueError("browser setup failed; install Chromium with 'python -m playwright install chromium' or use --browser-executable; check storage-state format") from exc

    def route(self, route):
        req = route.request
        url = req.url
        scope = self.c.client.scope
        previous=getattr(req,'redirected_from',None)
        hops=0
        while previous is not None and hops<=self.c.args.max_redirs:
            hops+=1
            previous=previous.redirected_from
        if hops and (not self.c.args.location or hops>self.c.args.max_redirs):
            error='redirect not followed (use -L/--location)' if not self.c.args.location else 'too many redirects'
            self.c.s['errors'].append({'url':url,'error':error})
            route.abort()
            return
        if not scope.allows(url) or time.monotonic() >= self.c.client.deadline:
            route.abort()
            return
        if req.resource_type in ("image", "media", "font"):
            route.abort()
            return
        pause = max(0, self.c.client.delay - (time.monotonic()-self.last))
        if pause:
            time.sleep(min(pause, max(0, self.c.client.deadline-time.monotonic())))
        self.last = time.monotonic()
        if self.last>=self.c.client.deadline:
            route.abort()
            return
        headers = dict(req.headers)
        if scope.credentials(url):
            headers.update({k.lower(): v for k, v in self.c.client.headers.items()})
        else:
            for name in ("authorization", "cookie", *[k.lower() for k in self.c.client.headers]):
                headers.pop(name, None)
            # Chromium ignores Cookie overrides on route.continue_. Fetch through
            # the API context with an explicit empty Cookie instead, then fulfill
            # this request. Redirects remain browser-visible and get scoped again.
            headers["cookie"] = ""
            headers["authorization"] = ""
        try:
            # Keep redirects visible to Chromium so each new URL is scoped.
            # Inspect the response before Chromium can follow its Location.
            response = route.fetch(headers=headers, max_redirects=0,
                timeout=max(100, min(self.c.args.timeout, self.c.client.deadline-time.monotonic())*1000))
            try:
                if response.status in (301,302,303,307,308) and (not self.c.args.location or hops>=self.c.args.max_redirs):
                    error='redirect not followed (use -L/--location)' if not self.c.args.location else 'too many redirects'
                    self.c.s['errors'].append({'url':url,'error':error,'status':response.status})
                    route.abort()
                    return
                route.fulfill(response=response)
            finally:
                response.dispose()
        except Exception:
            route.abort()

    def observe(self, req):
        if req.resource_type not in ("fetch", "xhr") or not self.c.client.scope.allows(req.url):
            return
        key = (req.method, req.url)
        if key in self.observed:
            return
        self.observed.add(key)
        from urllib.parse import parse_qs
        body_fields=[]
        try:
            body=req.post_data_json
            body_fields=sorted(body) if isinstance(body,dict) else []
        except Exception:
            pass
        self.c.s["observed"].append({"url": req.url, "method": req.method,
            "document_url": self.task["url"] if self.task else req.url,
            "query_parameters":sorted(parse_qs(urlsplit(req.url).query)),
            "body_parameters":body_fields,"header_names":sorted(req.headers)})

    def failed_request(self,req):
        if req.resource_type=='script' and self.c.client.scope.allows(req.url):
            if not any(error.get('url')==req.url for error in self.c.s['errors']):
                self.c.record_failure(req.url,'js',FetchError('browser script request failed',0))

    def websocket(self, route):
        equivalent = route.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        # WebSocket routing cannot strip handshake credentials like route.fetch.
        # Only explicitly credential-approved origins may connect.
        if self.c.client.scope.allows(equivalent) and self.c.client.scope.credentials(equivalent) and time.monotonic() < self.c.client.deadline:
            route.connect_to_server()
            self.c.s["observed"].append({"url": route.url, "method": None,
                "document_url": self.task["url"] if self.task else route.url, "transport": "websocket"})
        else:
            route.close()

    def visit(self, url, task):
        self.task = task
        self.pending = []
        page = self.context.new_page()
        try:
            remaining = max(.1, min(self.c.args.timeout, self.c.client.deadline-time.monotonic()))
            response = page.goto(url, wait_until="domcontentloaded", timeout=remaining*1000)
            remaining_ms = max(0, min(self.c.args.wait_ms, (self.c.client.deadline-time.monotonic())*1000))
            page.wait_for_timeout(remaining_ms)
            if response and response.status >= 400:
                raise FetchError("browser HTTP " + str(response.status), response.status)
            for req in self.pending:
                source = normalize(req.url, url)
                if not source or source in self.seen or not self.c.client.scope.allows(source):
                    continue
                if len(self.c.s["records"]) >= self.c.args.max_files - 1:
                    self.c.s["limited"] = True
                    self.c.record_failure(source,'js',FetchError('browser script skipped at --max-files limit',0))
                    break
                res = req.response()
                if not res or res.status >= 400:
                    self.c.record_failure(source,'js',FetchError('browser script response unavailable' if not res else 'browser HTTP '+str(res.status),res.status if res else None))
                    continue
                length = res.headers.get("content-length", "0")
                content_type=res.headers.get('content-type','')
                if length.isdigit() and int(length) > self.c.args.max_bytes:
                    self.c.record_failure(source,'js',FetchError('declared size exceeds --max-bytes',res.status,int(length),content_type))
                    continue
                body = res.body()
                if len(body) > self.c.args.max_bytes:
                    self.c.record_failure(source,'js',FetchError('response exceeds --max-bytes',res.status,len(body),content_type))
                    continue
                if looks_like_html(body,content_type):
                    self.c.record_failure(source,'js',FetchError('HTML response for JavaScript URL (possible SPA fallback)',res.status,len(body),content_type))
                    continue
                self.seen.add(source)
                self.c.save_download(body, source, "js", status=res.status, document_url=page.url, discovery="browser",depth=task["depth"],content_type=res.headers.get("content-type", ""))
                self.c.done.add("js:" + source)
                self.c.js_discovery(body.decode("utf-8", errors="replace"), source, {**task, "document_url": page.url, "chunk_depth": 0, '_reserved_files':1})
            html, final = page.content(), page.url
            self.sync_cookies(self.context.cookies())
            return html, final, response.status if response else None
        except FetchError:
            raise
        except Exception as exc:
            raise FetchError("browser navigation or script capture failed (check DNS, TLS, scope, or timeout)") from exc
        finally:
            page.close()

    def close(self):
        for name,operation in (('context','close'),('browser','close'),('pw','stop')):
            resource=getattr(self,name)
            if resource is None:continue
            try:getattr(resource,operation)()
            except Exception:
                state=getattr(self.c,'s',None)
                if state is not None:state['errors'].append({'error':'browser cleanup failed: '+name})
            finally:setattr(self,name,None)


# ================== CRAWLER ==================

"""Persistent breadth-first discovery. All analysis happens after downloads."""

import base64
import json
import time
from urllib.parse import unquote_to_bytes



def download_name(url, kind='js'):
    name=urlsplit(url).path.rsplit('/',1)[-1] or ('index.html' if kind=='page' else kind)
    return ''.join(char if char.isprintable() else '?' for char in name)


def file_size(size):
    for unit,scale in (('MiB',1024*1024),('KiB',1024)):
        if size>=scale:
            return f'{size/scale:.1f} {unit} ({size:,} bytes)'
    return f'{size:,} bytes'


def looks_like_html(body,content_type):
    prefix=body[:512].decode('utf-8',errors='replace').lstrip('\ufeff \t\r\n').lower()
    mime=content_type.split(';',1)[0].strip().lower()
    return mime in ('text/html','application/xhtml+xml') or prefix.startswith(('<!doctype html','<html'))


class Crawler:
    def __init__(self, store, client, args):
        self.store, self.client, self.args = store, client, args
        self.s = store.state
        self.done = set(self.s["done"])
        self.queued = {self.key(t) for t in self.s["queue"]}
        self.browser = None
        self.started = time.monotonic()
        self.client.deadline = self.started + args.max_runtime
        self.failures = []

    def save_download(self,body,url,kind,**metadata):
        digest=hashlib.sha256(body).hexdigest()
        previous=next((r for r in self.s['records'] if r['sha256']==digest and r['url']!=url),None)
        if previous:
            metadata['duplicate_of']=previous['url']
        record=self.store.put(body,url,kind,**metadata)
        if not self.args.quiet:
            name=download_name(metadata.get('requested_url') or url,kind)
            print(f"Depth {metadata.get('depth',0)}:  {name} — {file_size(len(body))}",flush=True)
        return record

    def show_failure(self,url,kind,error):
        if self.args.quiet:
            return
        details=[]
        if error.size is not None:
            details.append(file_size(error.size))
        if error.status is not None:
            details.append('HTTP '+str(error.status))
        if error.content_type:
            details.append(''.join(c if c.isprintable() else '?' for c in error.content_type)[:120])
        details.append(str(error))
        print('Skipped '+download_name(url,kind)+' — '+'; '.join(details),flush=True)

    def record_failure(self,url,kind,error):
        self.show_failure(url,kind,error)
        record={'url':url,'kind':kind,'error':str(error),'status':error.status}
        if error.size is not None:record.update(bytes=error.size,content_type=error.content_type)
        self.s['errors'].append(record)

    @staticmethod
    def key(task):
        return task["kind"] + ":" + task["url"]

    def enqueue(self, value, base, kind, depth=0, chunk_depth=0, document_url=None):
        url = normalize(value, base, fragment=(kind == "page"))
        if not url or not self.client.scope.allows(url):
            return
        if depth > self.args.depth or chunk_depth > self.args.chunk_depth:
            return
        task = {"url": url, "kind": kind, "depth": depth, "chunk_depth": chunk_depth,
                "document_url": document_url}
        key = self.key(task)
        if key in self.done or key in self.queued:
            return
        self.queued.add(key)
        self.s["queue"].append(task)
        self.s["edges"].append({"from": base, "to": url, "kind": kind})

    def js_discovery(self, text, source, task):
        for url in sorted(imports(text, source)):
            self.enqueue(url, source, "js", task["depth"], task["chunk_depth"] + 1, task["document_url"])
        if self.args.sourcemaps:
            for value in sourcemaps(text):
                if value.startswith("data:"):
                    try:
                        header, payload = value.split(",", 1)
                        if len(payload) > self.args.max_bytes * 2:
                            raise ValueError("oversized inline map")
                        body = base64.b64decode(payload, validate=True) if ";base64" in header else unquote_to_bytes(payload)
                        if len(body) > self.args.max_bytes:
                            raise ValueError("oversized inline map")
                        json.loads(body)
                        if len(self.s["records"]) < self.args.max_files-task.get('_reserved_files',0):
                            self.save_download(body, source + "#inline-sourcemap", "map", document_url=task["document_url"],depth=task["depth"],content_type="application/json (inline source map)")
                        else:
                            self.s["limited"] = True
                            self.s["errors"].append({"url": source, "error": "inline source map skipped at --max-files limit"})
                    except (ValueError, UnicodeError):
                        self.s["errors"].append({"url": source, "error": "invalid or oversized inline source map"})
                else:
                    self.enqueue(value, source, "map", task["depth"], task["chunk_depth"], task["document_url"])

    def html_discovery(self, html, url, task):
        doc = Document(html, url)
        for script in sorted(doc.scripts):
            self.enqueue(script, doc.base, "js", task["depth"], 0, doc.base)
        for inline in doc.inline:
            self.js_discovery(inline, doc.base, {**task, "chunk_depth": -1, "document_url": doc.base})
        for link in sorted(doc.links):
            if js_url(link):
                self.enqueue(link, doc.base, "js", task["depth"], 0, doc.base)
            else:
                self.enqueue(link, doc.base, "page", task["depth"] + 1, 0)

    def run(self):
        if not self.s["queue"] and not self.done:
            self.enqueue(self.args.url, self.args.url, "js" if js_url(self.args.url) else "page")
        interrupted = False
        progress=TerminalProgress('Crawling',enabled=not self.args.quiet,no_color=getattr(self.args,'no_color',False))
        progress.__enter__()
        try:
            if self.args.browser:
                self.browser = Browser(self)
                self.browser.start()
            while self.s["queue"]:
                if time.monotonic() >= self.client.deadline:
                    self.s["limited"] = True
                    break
                task = self.s["queue"][0]
                kind = task["kind"]
                progress.update(description='Downloading '+terminal_safe(download_name(task['url'],kind)),
                                completed=len(self.done),total=len(self.done)+len(self.s['queue']))
                count = sum(r["kind"] == "page" for r in self.s["records"])
                if (kind == "page" and count >= self.args.max_pages) or len(self.s["records"]) >= self.args.max_files:
                    self.s["limited"] = True
                    # Retain blocked tasks for resume but continue eligible JS work.
                    self.failures.append(self.s["queue"].pop(0))
                    continue
                try:
                    self.process(task)
                    self.done.add(self.key(task))
                    self.s["done"] = sorted(self.done)
                except FetchError as exc:
                    self.record_failure(task['url'],kind,exc)
                    self.failures.append(task)
                self.s["queue"].pop(0)
                self.store.save()
        except KeyboardInterrupt:
            interrupted = True
        finally:
            self.s["queue"].extend(self.failures)
            self.s["interrupted"] = interrupted
            try:
                try:
                    if self.browser:
                        self.browser.close()
                finally:
                    self.store.save()
            finally:
                progress.__exit__(None,None,None)
        return interrupted

    def process(self, task):
        kind, url = task["kind"], task["url"]
        if kind == "page" and self.browser:
            html, final_url, status = self.browser.visit(url, task)
            body = html.encode()
            if len(body) > self.args.max_bytes:
                raise FetchError("rendered HTML exceeds --max-bytes", 0)
            self.save_download(body, final_url, "page", status=status, document_url=final_url, requested_url=url,depth=task["depth"],content_type="text/html (rendered)")
            self.html_discovery(html, final_url, task)
            return
        response = self.client.get(url)
        text = response.body.decode("utf-8", errors="replace")
        is_html = looks_like_html(response.body,response.content_type)
        if kind == "js" and is_html:
            raise FetchError("HTML response for JavaScript URL (possible SPA fallback)", response.status,len(response.body),response.content_type)
        if kind == "map":
            try:
                data = json.loads(text)
                if not isinstance(data, dict) or not isinstance(data.get("sources", []), list):
                    raise ValueError()
                sections=data.get('sections',[])
                if not isinstance(sections,list) or not all(isinstance(section,dict) for section in sections):
                    raise ValueError()
                if not all(not section.get('url') or isinstance(section['url'],str) for section in sections):
                    raise ValueError()
            except (ValueError,TypeError) as exc:
                raise FetchError("invalid source map", response.status,len(response.body),response.content_type) from exc
        if kind == "map":
            for section in data.get("sections", []):
                if section.get("url"):
                    self.enqueue(section["url"], response.url, "map", task["depth"], task["chunk_depth"], task.get("document_url"))
        if kind == "page" and not is_html:
            raise FetchError("not an HTML page", response.status,len(response.body),response.content_type)
        self.save_download(response.body, response.url, kind, status=response.status,depth=task["depth"],content_type=response.content_type,
                       document_url=task.get("document_url") or (response.url if kind == "page" else None),
                       requested_url=url, chunk_depth=task["chunk_depth"])
        if kind == "page":
            self.html_discovery(text, response.url, task)
        elif kind == "js":
            self.js_discovery(text, response.url, task)


# ================== CLI ==================

"""Command-line interface for crawling and repeatable offline scanning."""

import argparse
import base64
import fnmatch
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit



def nonnegative(value):
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return n


def positive(value):
    n = nonnegative(value)
    if n == 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return n


def positive_float(value):
    import math
    n = float(value)
    if not math.isfinite(n) or n <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return n


def request_headers(values,cookie=None):
    headers={}
    for header in values:
        if '\r' in header or '\n' in header:
            raise ValueError('header values must not contain newlines')
        name,separator,value=header.partition(':')
        name=name.strip().lower()
        if not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+",name):
            raise ValueError("invalid --header; use 'Name: Value'")
        if name in ('host','content-length','transfer-encoding','accept-encoding'):
            raise ValueError('reserved transport header: '+name)
        headers[name]=value.strip()
    if cookie is not None:headers['cookie']=cookie
    for value in headers.values():
        if any(ord(char)<32 and char!='\t' or ord(char)==127 for char in value):
            raise ValueError('header and cookie values must not contain control characters')
        try:value.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValueError('header and cookie values must be ASCII; encode non-ASCII values explicitly') from exc
    return headers


def command_examples(prog):
    return f"""Examples:
  # Download, then run standard analysis (default output: ./example.test_assets)
  {prog} -u https://example.test/login -d 2

  # Browser discovery, source maps and deep analysis
  {prog} -u https://example.test/login -b -m -a -o ./results/deep

  # Arch system Chromium
  {prog} -u https://example.test/login -b -be /usr/bin/chromium -a

  # Custom request headers; repeat -H for each header
  {prog} -u https://example.test/ -H 'Authorization: Bearer YOUR_TOKEN' -H 'X-Custom-Header: value'

  # Proxy and opt-in redirects (each hop remains within allowed hosts)
  {prog} -u https://example.test/ -x http://127.0.0.1:8080 -L --max-redirs 5

  # Resume with the original URL, scope, depths and browser/map options
  {prog} -u https://example.test/login -d 2 -rs -o ./example.test_assets

  # Reanalyze saved downloads without making network requests
  {prog} -i ./example.test_assets -a -o ./results/rescan

  # Analyze one local JavaScript file or a HAR archive
  {prog} -i ./bundle.js -o ./results/file
  {prog} --har ./session.har -o ./results/har

  # Select secret rules, increase confidence, or compare reports
  {prog} -i ./bundle.js -or 'gitleaks/github-*' -mc 0.8 -o ./results/github
  {prog} -i ./bundle.js -df ./results/previous/results.json -o ./results/new

  # Cross-file analysis, cached repeats, HAR correlation and readable/SARIF exports
  {prog} -i ./example.test_assets -xf -ic -C ./.jscrawl-cache -tr ./session.har -bf -sf -o ./results/enriched

  # CI: exit 3 for high-severity secret candidates
  {prog} -i ./example.test_assets -fk secret -fs high -ec 3 -sf -q -o ./results/ci

  # Save a review decision; IDs appear in results.json
  {prog} review -r ./results/ci/results.json -i FINDING_ID -st false_positive -n 'Reviewed fixture' -rdb ./.jscrawl-review.json
  {prog} -i ./example.test_assets -rdb ./.jscrawl-review.json -o ./results/reviewed

  # Refresh locally stored detection rules and library advisories
  {prog} update-rules
  {prog} update-advisories
  {prog} rules

Standard analysis runs automatically after crawling. Add -a for deep analysis.
Terminal findings include source excerpts; -q hides them and -nc disables colors.
Saved reports redact secret values unless -R is supplied.
"""


def print_full_help(root):
    print(root.format_help())
    commands=next(action for action in root._actions if isinstance(action,argparse._SubParsersAction))
    for name,child in commands.choices.items():
        print(f"\n{name.upper()} — complete options\n")
        print(child.format_help())
    print(command_examples(root.prog))


class FullHelpAction(argparse.Action):
    def __init__(self,*args,root_parser,**kwargs):
        self.root_parser=root_parser
        super().__init__(*args,nargs=0,**kwargs)

    def __call__(self,argument_parser,namespace,values,option_string=None):
        print_full_help(self.root_parser)
        argument_parser.exit()


def default_output(args):
    if args.command=='crawl':
        try:
            parsed=urlsplit(args.url)
            name=(parsed.hostname or 'crawl').rstrip('.').encode('idna').decode('ascii').lower()
            if parsed.port:name+='_'+str(parsed.port)
        except (ValueError,UnicodeError):name='crawl'
        suffix='_assets'
    else:
        source=args.file or args.directory or args.har
        name=source.resolve().name if args.directory else source.stem
        suffix='_analysis'
    name=re.sub(r'[^a-zA-Z0-9._-]+','-',name).strip('.-') or 'crawl_hound'
    return Path(name+suffix)


class HoundArgumentParser(argparse.ArgumentParser):
    def parse_args(self,args=None,namespace=None):
        argv=list(sys.argv[1:] if args is None else args)
        legacy=None
        if getattr(self,'infer_inputs',False) and argv and argv[0] in ('crawl','scan'):
            legacy=argv.pop(0)
        parsed=super().parse_args(argv,namespace)
        if getattr(self,'infer_inputs',False):
            has_input=any(getattr(parsed,key,None) is not None for key in ('url','input','file','directory','har'))
            if parsed.command is not None:
                if has_input or legacy:self.error('maintenance commands cannot be combined with crawl or scan input')
                if argv.index(parsed.command)>0:
                    self.error('place maintenance options after the command: '+parsed.command+' [options]')
                return parsed
            if not has_input:self.error('provide -u/--url for a site or -i/--input for a local file or directory')
            if parsed.input is not None:
                source=parsed.input
                if source.is_dir():parsed.directory=source
                elif source.suffix.lower()=='.har':parsed.har=source
                else:parsed.file=source
            parsed.command='crawl' if parsed.url is not None else 'scan'
            if legacy and parsed.command!=legacy:self.error(legacy+' input does not match the selected mode')
            if parsed.command=='scan':
                provided={self._option_string_actions[token.split('=',1)[0]].dest
                          for token in argv if token.split('=',1)[0] in self._option_string_actions}
                invalid=provided & self.crawl_only
                if invalid:self.error('these options require -u/--url: '+', '.join(sorted(invalid)))
        if parsed.command in ('crawl','scan') and parsed.output is None:
            parsed.output=default_output(parsed)
        return parsed


def parser():
    prog=Path(os.environ.get('CRAWL_HOUND_PROG') or os.environ.get('JSCRAWL_PROG') or sys.argv[0]).name
    p = HoundArgumentParser(prog=prog,formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Download site assets locally, then analyze secrets, endpoints and client-side code.",
        usage='%(prog)s (-u URL | -i PATH | --har FILE) [options]\n       %(prog)s command [options]',
        epilog=f"Quick examples:\n  python {prog} -u https://example.test/login -d 2\n  python {prog} -i ./bundle.js -a -o ./results/scan\n\nUse --full-help for every option and more examples.\nStandard analysis runs by default; add -a for deep analysis.",allow_abbrev=False)
    p.infer_inputs=True
    p.crawl_only={'depth','chunk_depth','allow_host','auth_host','sourcemaps','browser','browser_executable',
                  'storage_state','wait_ms','max_pages','max_files','max_runtime','timeout','retries','delay',
                  'header','cookie','proxy','location','max_redirs','insecure','resume'}
    p.add_argument('-fh','--full-help',action=FullHelpAction,root_parser=p,help='show all command options and practical examples')
    p.add_argument("-V", "--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command",title='maintenance commands',metavar='command')
    inputs=p.add_argument_group('input (choose one)').add_mutually_exclusive_group()
    inputs.add_argument('-u','--url',help='starting HTTP(S) page or JavaScript URL')
    inputs.add_argument('-i','--input',type=Path,help='local directory, JavaScript/HTML/source-map file, or HAR capture')
    inputs.add_argument('-D','--directory',type=Path,help='local directory (explicit input type)')
    inputs.add_argument('-f','--file',type=Path,help='local JavaScript, HTML, or source-map file (explicit input type)')
    inputs.add_argument('-har','--har',type=Path,help='local HAR capture with saved response bodies')
    crawl = p.add_argument_group('crawl controls (with --url)')
    crawl.add_argument("-d", "--depth", type=nonnegative, default=1, help="page link depth; start page is 0 (default: 1)")
    crawl.add_argument("-cd", "--chunk-depth", type=nonnegative, default=5, help="import depth; direct page scripts are 0 (default: 5)")
    crawl.add_argument("-ah", "--allow-host", action="append", default=[], help="additional exact hostname; repeat for CDNs/APIs")
    crawl.add_argument("-ch", "--auth-host", action="append", default=[], help="additional exact host allowed to receive your headers/cookies")
    crawl.add_argument("-m", "--sourcemaps", action="store_true", help="download referenced maps and scan embedded original sources")
    crawl.add_argument("-hl", "--headless", "-b", "--browser", dest='browser', action="store_true", help="use Playwright Chromium to execute pages")
    crawl.add_argument("-be", "--browser-executable", help="path to a system Chromium executable")
    crawl.add_argument("-ss", "--storage-state", help="Playwright session JSON (requires --browser)")
    crawl.add_argument("-w", "--wait-ms", type=nonnegative, default=1500, help="bounded browser observation window after DOM ready")
    crawl.add_argument("-mp", "--max-pages", type=positive, default=50, help="maximum pages to save (default: %(default)s)")
    crawl.add_argument("-mf", "--max-files", type=positive, default=500, help="total saved HTML/script/map records")
    crawl.add_argument("-mr", "--max-runtime", type=positive_float, default=300, help="crawl runtime budget in seconds (analysis follows)")
    crawl.add_argument("-timeout", "--timeout", "-t", type=positive_float, default=20, help="HTTP/browser request timeout in seconds (default: %(default)s)")
    crawl.add_argument("-retry", "--retries", "-r", type=nonnegative, default=2, help="retries after transient HTTP failures (default: %(default)s)")
    crawl.add_argument("-dl", "--delay", type=float, default=.2, help="minimum seconds between requests (default: .2)")
    crawl.add_argument("-H", "--header", action="append", default=[], help="'Name: Value'; repeat -H for multiple headers; sent to credential origins only")
    crawl.add_argument("-c", "--cookie", help="inline Cookie header; sent to credential origins only")
    crawl.add_argument("-x", "--proxy", "-proxy", "-p", help="HTTP proxy URL, e.g. http://127.0.0.1:8080")
    crawl.add_argument('-L','--location',action='store_true',help='follow HTTP redirects within allowed hosts (default: disabled)')
    crawl.add_argument('-M','--max-redirs',type=nonnegative,default=5,help='maximum redirect hops with -L (default: 5; 0 blocks redirects)')
    crawl.add_argument("-k", "--insecure", action="store_true", help="explicitly disable TLS certificate verification")
    crawl.add_argument("-rs", "--resume", action="store_true", help="continue checkpointed work in --output")
    for command in (p.add_argument_group('analysis and output'),):
        output_help='output directory (default: ./<domain>_assets or ./<input-name>_analysis)'
        command.add_argument("-o", "--output", type=Path, default=None, help=output_help)
        command.add_argument('-xf','--cross-file',action='store_true',help='resolve recorded ESM imports, shared clients and simple request wrappers')
        command.add_argument('-ic','--incremental',action='store_true',help='reuse analysis for unchanged content and dependencies')
        command.add_argument('-C','--cache-dir',type=Path,default=Path('.jscrawl-cache'),help='incremental cache directory (default: ./.jscrawl-cache)')
        command.add_argument('-bf','--beautify',action='store_true',help='export readable JavaScript with original/verified formatted source links')
        command.add_argument('-tr','--traffic',type=Path,action='append',default=[],help='merge a manually captured HAR archive (repeatable, offline import)')
        command.add_argument('-rdb','--review-db',type=Path,help='persisted review decisions to apply to findings')
        command.add_argument('-ir','--include-reviewed',action='store_true',help='include ignored/false-positive findings for inspection')
        command.add_argument('-sf','--sarif',action='store_true',help='also export results.sarif for code-scanning integrations')
        command.add_argument('-fk','--fail-on-kind',action='append',default=[],help='CI failure finding kind (repeatable, e.g. secret)')
        command.add_argument('-fs','--fail-on-severity',choices=tuple(SEVERITIES),help='CI minimum severity; combines with --fail-on-kind')
        command.add_argument('-ec','--finding-exit-code',type=positive,default=3,help='CI finding exit code, 3–125 (default: 3)')
        command.add_argument("-a", "--deep-analysis", action="store_true", help="enable deeper decoding, data-flow/security reviews and per-file analysis diagnostics")
        command.add_argument("-at", "--analysis-timeout", type=positive_float, default=10, help="syntax traversal budget per file in seconds (default: 10)")
        command.add_argument("-ad", "--advisory-db", type=Path, default=DEFAULT_DATA_DIR / "retirejs.json", help="local RetireJS advisory snapshot (no network during analysis)")
        command.add_argument("--secrets", action=argparse.BooleanOptionalAction, default=True, help="secret detection (default: enabled)")
        command.add_argument("-e", "--endpoints", action=argparse.BooleanOptionalAction, default=True, help="endpoint/route analysis (default: enabled)")
        command.add_argument("-mb", "--max-bytes", type=positive, default=16*1024*1024, help="maximum bytes per downloaded or analyzed file")
        command.add_argument("-R", "--reveal-secrets", action="store_true", help="include full values and URL queries in reports")
        command.add_argument("-mc", "--min-confidence", type=float, default=.5, help="minimum finding confidence, 0–1 (default: %(default)s)")
        command.add_argument("-rf", "--rules-file", type=Path, help="additional JSON secret rules")
        command.add_argument("-or", "--only-rule", action="append", default=[], help="secret rule ID/glob to run (repeatable)")
        command.add_argument("-dr", "--disable-rule", action="append", default=[], help="secret rule ID/glob to skip (repeatable)")
        command.add_argument("-ig", "--ignore-file", type=Path, help="one finding ID, secret fingerprint or rule ID per line")
        command.add_argument("-df", "--diff", type=Path, help="only report stable findings absent from a previous results.json")
        command.add_argument("-nc", "--no-color", action="store_true", help="disable colored terminal findings (also respects NO_COLOR)")
        command.add_argument("-s", "-silent", "--silent", "-q", "--quiet", dest='quiet', action="store_true", help="suppress terminal output; reports are still saved")
    for name in ("update-rules", "update-advisories"):
        update = commands.add_parser(name, help="download a pinned upstream data snapshot with its license",allow_abbrev=False)
        update.add_argument("-o", "--output", type=Path, default=DEFAULT_DATA_DIR, help="data directory (default: rules beside this script)")
    p.add_argument("-ns", dest="secrets", action="store_false", help="short form of --no-secrets")
    p.add_argument("-ne", dest="endpoints", action="store_false", help="short form of --no-endpoints")
    review=commands.add_parser('review',help='save a finding review state and note',allow_abbrev=False)
    review.add_argument('-r','--report',type=Path,required=True,help='results.json containing the finding')
    review.add_argument('-i','--finding',required=True,help='finding ID or stable ID')
    review.add_argument('-st','--status',choices=('confirmed','false_positive','ignored','unreviewed'),required=True)
    review.add_argument('-n','--note',default='',help='reviewer note')
    review.add_argument('-rdb','--review-db',type=Path,default=Path('.jscrawl-review.json'),help='review database to write')
    commands.add_parser("rules", help="list available secret rules",allow_abbrev=False)
    for child in commands.choices.values():
        child.add_argument('-fh','--full-help',action=FullHelpAction,root_parser=p,help='show the full command reference and examples')
    return p


def options(args):
    # Validate report filters before downloading or creating any scan output.
    if args.diff:load_report(args.diff)
    if args.review_db:load_review_db(args.review_db,missing_ok=False)
    if args.ignore_file:Path(args.ignore_file).read_text()
    rules = load_rules(args.rules_file)
    if args.only_rule:
        rules = [r for r in rules if any(fnmatch.fnmatchcase(r["id"], g) for g in args.only_rule)]
        if not rules:raise ValueError('no secret rules match --only-rule; use the rules command to list IDs')
    rules = [r for r in rules if not any(fnmatch.fnmatchcase(r["id"], g) for g in args.disable_rule)]
    return dict(secrets=args.secrets, endpoints=args.endpoints, reveal=args.reveal_secrets,
                min_confidence=args.min_confidence, rules=rules, max_bytes=args.max_bytes,
                deep=args.deep_analysis, analysis_timeout=args.analysis_timeout,
                advisory_db=load_advisories(args.advisory_db), extract_dir=args.output,
                progress=args.deep_analysis and not args.quiet)


def import_har(args):
    if args.har.stat().st_size > args.max_bytes * 8:
        raise ValueError("HAR exceeds 8 × --max-bytes; split it or raise the limit")
    har = json.loads(read_limited(args.har,args.max_bytes*8))
    if not isinstance(har,dict) or not isinstance(har.get('log'),dict) or not isinstance(har['log'].get('entries'),list):
        raise ValueError('HAR must contain log.entries as an array')
    store = Store(args.output, config={"har": str(args.har.resolve())})
    for index,entry in enumerate(har["log"]["entries"]):
        try:
            if not isinstance(entry,dict):
                raise ValueError('entry must be an object')
            request=entry.get('request',{})
            response=entry.get('response',{})
            if not isinstance(request,dict) or not isinstance(response,dict) or not isinstance(response.get('content',{}),dict):
                raise ValueError('invalid request or response object')
            if not isinstance(request.get('url',''),str) or not isinstance(response.get('content',{}).get('mimeType',''),str):
                raise ValueError('invalid request URL or content type')
            request=entry.get("request",{})
            response = entry.get("response", {})
            content = response.get("content", {})
            text = content.get("text")
            url = request.get("url", "")
            if entry.get('_resourceType') in ('fetch','xhr') or 'json' in content.get('mimeType',''):
                post=request.get('postData',{})
                body_names=[p.get('name') for p in post.get('params',[]) if p.get('name')]
                try:
                    parsed=json.loads(post.get('text','null'))
                    if isinstance(parsed,dict):
                        body_names.extend(parsed)
                except ValueError:
                    pass
                from urllib.parse import parse_qs
                observation={'url':url,'method':request.get('method'),
                    'document_url':args.har.name,'query_parameters':sorted(parse_qs(urlsplit(url).query)),
                    'body_parameters':sorted(set(body_names)),
                    'header_names':sorted(h.get('name','') for h in request.get('headers',[]) if h.get('name'))}
                store.state['observed'].append(validate_observation(observation))
            if not text or not isinstance(text, str):
                continue
            body = base64.b64decode(text, validate=True) if content.get("encoding") == "base64" else text.encode()
            if len(body) > args.max_bytes:
                store.state["errors"].append({"error": "HAR body exceeds --max-bytes"})
                continue
            mime = content.get("mimeType", "").lower()
            if "javascript" in mime or urlsplit(url).path.endswith((".js", ".mjs", ".cjs")):
                kind = "js"
            elif "html" in mime:
                kind = "page"
            else:
                continue
            store.put(body, url, kind, status=response.get("status"))
        except (ValueError,TypeError,AttributeError) as exc:
            store.state['errors'].append({'entry':index,'error':'invalid HAR entry: '+type(exc).__name__})
    store.save()
    return store.root, store.state["records"], store.state["errors"]


def local_input(args):
    if args.har:
        return import_har(args)
    if args.file:
        path = args.file.resolve()
        if not path.is_file():
            raise ValueError("--file does not exist")
        return path.parent, [{"file": path.name, "url": str(path), "kind": "map" if path.suffix.lower()==".map" else "page" if path.suffix.lower() in (".html",".htm") else "js"}], []
    root = args.directory.resolve()
    if not root.is_dir():
        raise ValueError("--directory does not exist")
    manifest = root / "manifest.json"
    if root.name == "downloads" and (root.parent / "manifest.json").is_file():
        root = root.parent
        manifest = root / "manifest.json"
    if manifest.exists():
        return root, validate_records(json.loads(manifest.read_text())["records"]), []
    records = []
    output = args.output.resolve()
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or output in path.parents:
            continue
        if path.suffix.lower() not in (".js", ".mjs", ".cjs", ".html", ".htm", ".map", ".ts", ".tsx", ".jsx"):
            continue
        records.append({"file": str(path.relative_to(root)), "url": str(path),
                        "kind": "map" if path.suffix.lower()==".map" else "page" if path.suffix.lower() in (".html",".htm") else "js"})
    return root, records, []


def execute(args):
    opts = options(args)
    terminal=TerminalFindings(args.no_color) if not args.quiet else None
    if terminal:
        opts['on_finding']=terminal.capture
    interrupted, metadata = False, {}
    if args.command == "crawl":
        args.url = normalize(args.url, args.url, fragment=True)
        if not args.url:
            raise ValueError("--url must be an absolute HTTP(S) URL without embedded credentials")
        if args.storage_state and not args.browser:
            raise ValueError("--storage-state requires --browser")
        import math
        if not math.isfinite(args.delay) or args.delay < 0:
            raise ValueError("--delay must be a finite nonnegative number")
        scope = Scope(args.url, args.allow_host, args.auth_host)
        if not scope.auth_hosts.issubset(scope.hosts):
            raise ValueError("each --auth-host must also be an --allow-host")
        config = {k: getattr(args, k) for k in ("url", "depth", "chunk_depth", "allow_host", "auth_host", "browser", "sourcemaps")}
        headers = request_headers(args.header,args.cookie)
        store = Store(args.output, args.resume, config)
        client = Client(scope, args.timeout, args.retries, args.delay, args.max_bytes, headers, args.proxy, args.insecure,
                        follow_redirects=args.location,max_redirects=args.max_redirs)
        try:
            interrupted = Crawler(store, client, args).run()
        finally:
            client.close()
        root, records, errors = store.root, store.state["records"], list(store.state["errors"])
        metadata = {"pending": len(store.state["queue"]), "limited": store.state["limited"], "interrupted": interrupted}
    else:
        root, records, errors = local_input(args)
        if not args.har and args.output.resolve() == root.resolve():
            raise ValueError("offline output must differ from the input directory; choose a new report directory")
        if (args.output / "results.json").exists():
            raise ValueError("report already exists; choose a new --output directory")
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    observations=list(store.state['observed']) if args.command=='crawl' else (
        json.loads((args.output/'state.json').read_text()).get('observed',[]) if args.har else [])
    records=[{**record,'_root':str(root)} for record in records]
    for index,archive in enumerate(args.traffic):
        traffic_args=argparse.Namespace(har=archive,output=args.output/'traffic'/str(index),max_bytes=args.max_bytes)
        traffic_root,traffic_records,traffic_errors=import_har(traffic_args)
        traffic_state=json.loads((traffic_root/'state.json').read_text())
        observations.extend(traffic_state.get('observed',[]))
        records.extend({**record,'file':str(Path('traffic')/str(index)/record['file']),'_root':str(args.output)} for record in traffic_records)
        errors.extend(traffic_errors)
    modules=ModuleIndex(root,records,args.max_bytes,args.analysis_timeout) if args.cross_file else None
    if modules:opts['modules']=modules
    cache=None
    if args.incremental:
        profile={'deep':args.deep_analysis,'secrets':args.secrets,'endpoints':args.endpoints,'reveal':args.reveal_secrets,
                 'confidence':args.min_confidence,'timeout':args.analysis_timeout,'cross_file':args.cross_file,
                 'rules':opts['rules'],'advisories':opts['advisory_db']}
        cache=AnalysisCache(args.cache_dir,hashlib.sha256(json.dumps(profile,sort_keys=True).encode()).hexdigest())
        opts['cache']=cache
    if not args.quiet:
        profile='deep' if args.deep_analysis else 'standard'
        print(f"\nStarting JavaScript analysis ({profile}) — {len(records)} saved files...",flush=True)
    with TerminalProgress('Analyzing',total=len(records),enabled=not args.quiet,no_color=args.no_color) as progress:
        findings, scan_errors = scan_records(root, records, status=progress, **opts)
    errors.extend(scan_errors)

    if args.endpoints:
        for observation in observations:
            raw = observation["url"]
            identity = json.dumps(["observed", raw, observation["method"]])
            findings.append({"id": hashlib.sha256(identity.encode()).hexdigest(), "kind": "endpoint",
                "value": report_url(raw, args.reveal_secrets,opts["rules"]), "method": observation["method"],
                "source": report_url(observation["document_url"], args.reveal_secrets,opts["rules"]), "confidence": 1.0,
                "evidence": "browser-request" if args.command=='crawl' and observation in store.state['observed'] else "har-request", "transport": observation.get("transport", "http"),
                "query_parameters":observation.get("query_parameters",[]), "body_parameters":observation.get("body_parameters",[]),
                "header_names":observation.get("header_names",[])})
            try:
                host=urlsplit(raw).hostname
                if host:
                    findings.append({'id':hashlib.sha256(('observed-host:'+host).encode()).hexdigest(),
                        'kind':'domain','value':host,'source':scrub_url(observation['document_url'],args.reveal_secrets),
                        'confidence':1.0,'evidence':'observed-request','role':'api','severity':'info'})
            except ValueError:
                pass
    annotate_findings(findings, observations, records,
                      browser_executed=bool(args.command=='crawl' and args.browser or args.command=='scan' and args.har or args.traffic))
    metadata["analysis_profile"]="deep" if args.deep_analysis else "standard"
    metadata['cross_file']=bool(args.cross_file)
    if cache:
        metadata['analysis_cache']={'hits':cache.hits,'misses':cache.misses}
        if cache.write_errors:metadata['analysis_cache']['write_errors']=cache.write_errors
    if modules:errors.extend(modules.errors)
    metadata["secret_rule_count"]=len(opts["rules"])
    metadata["advisory_libraries"]=len(opts["advisory_db"])
    metadata["rule_pack_version"]=RULE_PACK_VERSION
    for name in ('rules','advisories'):
        if name=='advisories' and args.advisory_db.resolve()!=(DEFAULT_DATA_DIR/'retirejs.json').resolve():
            metadata['advisory_database']={'file':str(args.advisory_db.resolve())}
            continue
        reference=DEFAULT_DATA_DIR/(name+'-metadata.json')
        if reference.exists():
            try:
                snapshot=json.loads(reference.read_text())
                if not isinstance(snapshot,dict):raise ValueError()
                metadata[name+"_snapshot"]=snapshot
            except (OSError,ValueError):
                errors.append({'file':reference.name,'error':'invalid reference snapshot metadata'})
    if (DEFAULT_DATA_DIR / "gitleaks.toml").exists():
        metadata["unsupported_upstream_rules"]=imported_rules(str(DEFAULT_DATA_DIR / "gitleaks.toml"))[1]
    for error in errors:
        if "url" in error:
            error["url"] = report_url(error["url"], args.reveal_secrets,opts['rules'])
    report = write_report(args.output, findings, errors, records, args.reveal_secrets,
                          args.ignore_file, args.diff, metadata,args.review_db,args.include_reviewed)
    graph_records=[]
    for record in records:
        try:
            path=contained_file(record.get('_root',root),record['file'])
            if path.is_file() and path.stat().st_size<=args.max_bytes:graph_records.append(record)
        except (OSError,ValueError):continue
    request_graph(args.output,graph_records,report['findings'],store.state['edges'] if args.command=='crawl' else (),observations if args.endpoints else (),max_bytes=args.max_bytes,rules=opts['rules'],reveal=args.reveal_secrets)
    if args.beautify:readable_sources(args.output,root,graph_records,report['findings'],max_bytes=args.max_bytes)
    if args.sarif:sarif_export(args.output,report['findings'],root,records)
    policy_matched=ci_failure(report['findings'],args.fail_on_kind,args.fail_on_severity)
    report['ci_policy']={'matched':policy_matched,'kinds':args.fail_on_kind,'minimum_severity':args.fail_on_severity,'finding_exit_code':args.finding_exit_code}
    atomic_json(args.output/'results.json',report)
    if terminal:
        captured={event['id'] for event in terminal.events}
        for finding in report['findings']:
            if finding['id'] not in captured:
                terminal.capture(finding,'')
        terminal.render(report['findings'])
    if not args.quiet:
        print("Saved:", args.output.resolve() / "results.json")
        print("Files:", len(records), " Findings:", sum(report["counts"].values()), " Errors:", len(errors))
        print("Counts:", json.dumps(report["counts"], sort_keys=True))
        if metadata.get("pending"):
            print("Pending downloads:", metadata["pending"], "(use --resume with the same discovery options)")
    if interrupted:
        return 130
    if errors or metadata.get('pending'):return 2
    return args.finding_exit_code if policy_matched else 0


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.command in ("update-rules", "update-advisories"):
        try:
            update_reference("rules" if args.command == "update-rules" else "advisories", args.output)
            return 0
        except (OSError,ValueError,httpx.HTTPError) as exc:
            print("Reference update failed:",type(exc).__name__,file=sys.stderr)
            return 1
    if args.command == "rules":
        try:
            for rule in load_rules():
                print(rule["id"], "confidence=" + str(rule["confidence"]), rule.get('severity','medium'))
            return 0
        except (OSError,ValueError,TypeError,KeyError) as exc:
            print('Cannot load rules:',str(exc) if isinstance(exc,ValueError) else type(exc).__name__,file=sys.stderr)
            return 1
    if args.command=='review':
        try:return review_command(args)
        except (OSError,ValueError,TypeError,KeyError) as exc:
            print('Review failed:',str(exc) if isinstance(exc,ValueError) else type(exc).__name__,file=sys.stderr)
            return 1
    if not 3 <= args.finding_exit_code <= 125:p.error('--finding-exit-code must be between 3 and 125')
    if not 0 <= args.min_confidence <= 1:
        p.error("--min-confidence must be between 0 and 1")
    try:
        if args.secrets or args.endpoints:
            check_analysis_dependencies()
        return execute(args)
    except KeyboardInterrupt:
        message='Interrupted. Crawl checkpoints are preserved; retry with --resume.' if args.command=='crawl' else 'Analysis interrupted.'
        print('\n'+message,file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # Configuration errors should be actionable without traceback or credentials.
        print("Error:", str(exc) if isinstance(exc, ValueError) else type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
