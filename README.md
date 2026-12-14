# crawl_hound

Download a site's web assets and look through its JavaScript, HTML, and source maps for endpoints, possible secrets, and dependency versions. You can crawl a site, scan files you've already saved, or import a HAR capture.

Downloads finish before analysis starts. Findings include source filenames and locations so you can check the evidence yourself. Use the crawler on sites you own or have permission to assess.

## Install

Requires Python 3.10+. Keep the repository together, including `crawl_hound.py` and `rules/`. Node.js isn't required.

```bash
git clone git@github.com:NoobGajen/crawl_hound.git
cd crawl_hound
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python crawl_hound.py --help
```

For direct Python commands, run from the repository directory with this environment active. In a new shell, activate it again with `source .venv/bin/activate`. Browser mode also needs Chromium, covered below.

### Use a symlink to run from anywhere

After installation, run these commands from the repository directory:

```bash
chmod +x crawl_hound.py
mkdir -p "$HOME/.local/bin"
ln -sfn "$PWD/crawl_hound.py" "$HOME/.local/bin/crawl_hound"
export PATH="$HOME/.local/bin:$PATH"
crawl_hound --help
```

The symlink points to the script inside your clone. The script finds that location and uses its `.venv/bin/python`, so you don't need to activate the environment when running `crawl_hound` from another directory.

To keep the command available in new terminals, add the `export PATH` line to your shell's startup file, such as `~/.bashrc` or `~/.zshrc`.

You can then run it from any directory. Replace `/path/to/js_files` with your saved assets:

```bash
cd /tmp
crawl_hound -i /path/to/js_files -o /tmp/crawl-report
```

Relative input and output paths are based on your current directory. For example, `-i ./js_files` from `/tmp` means `/tmp/js_files`. `-o` names a directory; the main report above is `/tmp/crawl-report/results.json`.

All examples below also work through the symlink: replace `python crawl_hound.py` with `crawl_hound`. For example:

```bash
crawl_hound -u https://app.example.test/ -d 2
crawl_hound -i ./bundle.js -a -o ./results/scan
crawl_hound --full-help
```

If the command reports missing packages, run this from the repository directory to install them into the environment used by the symlink:

```bash
.venv/bin/python -m pip install -r requirements.txt
```

Keep the clone, its `.venv`, and `rules/` in place. If you move the repository, recreate the virtual environment and symlink at the new location. Direct `python crawl_hound.py` runs continue to use the interpreter you select.

## Choose an input

The input selects the mode, so you don't need to type `crawl` or `scan`:

```bash
# Download and analyze a site
python crawl_hound.py -u https://app.example.test/

# Analyze a local directory or file without making network requests
python crawl_hound.py -i ./saved-assets
python crawl_hound.py -i ./bundle.js

# Import saved traffic
python crawl_hound.py -i ./session.har
```

`-i` / `--input` is always local. It recognizes existing directories and `.har` files; other paths are treated as individual files. `-D`, `-f`, and `--har` remain available when you want to specify the input type. Choose one input per run. Crawl-only settings such as headers, proxies, and headless mode require `-u`.

### Familiar flags

The flag choices follow common conventions from [Katana](https://github.com/projectdiscovery/katana), [LinkFinder](https://github.com/GerbenJavado/LinkFinder), and [curl](https://curl.se/docs/manpage.html):

| Task | Flag |
| --- | --- |
| Target URL | `-u`, `--url` |
| Local input | `-i`, `--input` |
| Crawl depth | `-d`, `--depth` |
| Output directory | `-o`, `--output` |
| Request header | `-H`, `--header` (repeatable) |
| Proxy | `-x`, `--proxy`; `-proxy` also works |
| Headless browser | `-hl`, `--headless`; `-b` / `--browser` also work |
| Request timeout | `--timeout`, `-timeout`; `-t` also works |
| Request retries | `--retries`, `-retry`; `-r` also works |
| Follow allowed redirects | `-L`, `--location` |
| Disable TLS verification | `-k`, `--insecure` |
| Hide progress and findings | `-s`, `--silent`; `-silent` and `-q` also work |
| Disable ANSI colors | `-nc`, `--no-color` |

The options match familiar tasks, but their defaults and output formats belong to crawl_hound. In particular, `-o` names a directory of reports, and `-s` means silent; secret detection remains enabled unless you use `--no-secrets`. Older `crawl` and `scan` command forms are still accepted.

## What it finds

Standard analysis runs by default.

| Feature | What you get |
| --- | --- |
| Possible secrets | Provider token patterns, private keys, JWTs, and credential assignments, using built-in and Gitleaks rules |
| Requests and endpoints | Fetch, Axios, WebSocket, and EventSource calls, including supported aliases and Axios base URLs |
| Request details | HTTP methods, query parameter names, body field names, and header names; body and header values aren't exported as request templates |
| Routes and GraphQL | Route candidates, selected URL query parameter calls, and named queries, mutations, and subscriptions |
| Infrastructure | Domains, API hosts, email addresses, IPv4 addresses, storage references, connection strings, and webhook URLs |
| Dependencies | Versions found in library banners, filenames, and supported RetireJS extractors, plus advisory matches from the local snapshot |
| Source maps | Available original source files, including embedded and indexed maps, with generated-source locations where mappings exist |
| Runtime evidence | Browser or HAR observations compared with static request candidates, showing what was observed during that session |

Unresolved URL parts stay as `${expression}`. Host classifications and advisory matches are hints for review. A credential match doesn't establish that a key works, and a code pattern doesn't prove an exploitable vulnerability.

### Deep analysis

Add `-a` to inspect more code patterns:

- Decode bounded literal `atob()` and `decodeURIComponent()` strings as data.
- Flag high-entropy strings as low-confidence secret candidates.
- Follow supported local variable flows from location, referrer, cookies, and messages toward requests or DOM/code sinks.
- Find uses of `innerHTML`, `document.write`, `eval`, `Function`, string timers, navigation assignments, and cookie writing.
- Review browser storage, authorization headers, OAuth configuration, `postMessage`, message handlers, and feature or role conditions.

Deep mode also prints per-file analysis timings and counts. The static analyzer doesn't execute extracted snippets. Its security reviews remain `confirmed: false` until you make a separate review decision; it cannot establish server authorization, sanitizer correctness, or arbitrary runtime data flow.

## Crawl a site

Replace `app.example.test` with your site's address:

```bash
python crawl_hound.py -u https://app.example.test/ -d 2
```

This saves files and reports in `app.example.test_assets/` under your current directory. Use `-o` to choose another directory:

```bash
python crawl_hound.py -u https://app.example.test/ -d 2 -a -o ./results/example
```

`-d` controls page depth: the start page is depth 0. `-cd` controls static import depth: directly referenced scripts are depth 0. Literal ESM imports and supported Vite dependency tables are followed. The crawler doesn't fetch every string ending in `.js`.

The starting hostname is the default scope. Add exact hosts with repeated `-ah` options when your site uses a separate asset host. Hostnames are compared case-insensitively using the same ASCII/punycode form as HTTPX, including internationalized domain names. HTTP redirects require `-L`; every hop still has to pass the scope checks.

### Browser mode and source maps

Browser mode runs page JavaScript and observes requests and scripts loaded at runtime. It doesn't click controls or submit forms. Images, fonts, media, and service workers are blocked during discovery.

```bash
.venv/bin/python -m playwright install chromium
python crawl_hound.py -u https://app.example.test/ -hl -m -a -o ./results/browser
```

`-m` downloads referenced source maps and scans available originals. On Arch, you can use an installed system Chromium with `-hl -be /usr/bin/chromium`. `-w` sets the browser observation window in milliseconds.

Browser JavaScript may discover additional scripts even when static crawl depths are set to zero. An endpoint marked as not observed was simply absent from that captured session.

### Sessions, proxies, and scope

| Option | Use |
| --- | --- |
| `-ah HOST` | Allow an additional exact hostname; repeat for more hosts |
| `-H 'Name: Value'` | Add a header; repeat for multiple headers |
| `-c 'name=value'` | Supply a Cookie header |
| `-ss FILE` | Load Playwright storage state in browser mode; supports cookies and localStorage, not sessionStorage |
| `-ch HOST` | Allow credentials to an additional host that is also allowed with `-ah` |
| `-x URL` | Use an HTTP proxy; `-p` is an alias |
| `-L` | Follow allowed HTTP redirects |
| `-M N` | Limit redirect hops; defaults to 5, and 0 blocks redirects |
| `-k` | Disable TLS certificate verification for a run; verification is enabled by default |

Credentials default to the exact starting origin. Browser cookies keep their Secure, expiry, and path restrictions when shared with HTTPX; cookies removed from the browser are removed from that bridge too. Adding a host with `-ah` alone doesn't authorize sending it your credentials. Browser WebSockets also require a credential-approved origin because their handshake cookies cannot be stripped by the routing layer.

### Limits and resume

Use limits to keep a crawl manageable:

| Option | Limit |
| --- | --- |
| `-mp` | Saved pages; default 50 |
| `-mf` | Saved HTML, script, and map records; default 500 |
| `-mr` | Crawl runtime in seconds; default 300, excluding analysis |
| `-mb` | Bytes per downloaded or analyzed file; default 16 MiB |
| `-t` | Request timeout in seconds; default 20 |
| `-r` | Retries after transient failures; default 2 |
| `-dl` | Minimum delay between requests in seconds; default 0.2 |
| `-at` | Syntax traversal budget per file in seconds; default 10 |

Exhausting a syntax or data-flow traversal budget marks the analysis as incomplete and returns exit code 2, while preserving the available findings. The traversal budget doesn't time-limit parsing, custom regexes, or advisory extractors. Use trusted rule files. Browser download limits are checked after Chromium may already have buffered a response.

To continue a crawl, repeat its discovery settings with `-rs` and the same output directory:

```bash
python crawl_hound.py -u https://app.example.test/ -d 2 -a -rs -o ./results/example
```

Completed downloads are reused, and pending or failed work is retried. Existing content-addressed files are checked against newly received content before reuse. You can raise limits or refresh authentication. Keep the URL, host scope, depths, browser mode, and source-map setting unchanged. Existing output is preserved; use a new directory for a separate run, and don't run two crawlers against one output directory.

## Scan saved files or traffic

These scans make no network requests:

```bash
# One JavaScript, HTML, or source-map file
python crawl_hound.py -i ./bundle.js -o ./results/bundle

# A directory of saved assets
python crawl_hound.py -i ./saved-assets -a -o ./results/scan

# A HAR capture with saved response bodies
python crawl_hound.py --har ./session.har -o ./results/har
```

Without `-o`, offline scans use `<input-name>_analysis/`. Missing source maps and original files aren't fetched. External indexed source-map sections can resolve to files already recorded in a directory scan; scanning one map file doesn't implicitly read its neighbors. HAR import scans included HTML/JavaScript bodies and records Fetch/XHR/JSON request metadata. HAR files are limited to eight times `-mb` before parsing.

Use `-tr` to merge manually captured traffic into a directory scan or crawl; repeat it for multiple HAR files:

```bash
python crawl_hound.py -i ./saved-assets -tr ./session.har -xf -o ./results/correlated
```

Imported JavaScript joins the analysis, and observed requests are correlated with static candidates. Importing a HAR doesn't log into or interact with a website.

## Follow references and read the source

`-xf` resolves supported ESM imports and re-exports, shared Axios clients, and simple request wrappers across files already included in the scan:

```bash
python crawl_hound.py -i ./saved-assets -xf -bf -o ./results/readable
```

`-bf` adds an HTML source viewer and formatted JavaScript copies. Finding links use formatted lines only when the original and formatted token sequences match; otherwise they point to the original source.

Every run writes a request graph in JSON and Graphviz DOT format. It connects recorded pages, scripts, imports, and request candidates with available methods, evidence, and source lines. Candidate imports in the graph aren't fetched automatically.

Cross-file resolution is bounded. It doesn't resolve arbitrary package imports, CommonJS exports, or full control flow. Readable source views contain the original content, including any embedded secrets.

## Rules, filters, and acknowledgements

crawl_hound combines its own checks with two upstream projects:

| Source | How crawl_hound uses it | License and credit |
| --- | --- | --- |
| Built-in rules | Seven checks for AWS key IDs, GitHub tokens, Stripe keys, Slack tokens, private keys, JWTs, and credential assignments | Part of crawl_hound, under [MIT](LICENSE) |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | The bundled `gitleaks.toml` supplies provider-specific secret patterns, keywords, entropy thresholds, and supported allowlists | [MIT](rules/LICENSE.gitleaks), copyright Zachary Rice; thanks to the Gitleaks maintainers and contributors |
| [RetireJS](https://github.com/RetireJS/retire.js) | The bundled `retirejs.json` supplies library version extractors and vulnerability advisory ranges | [Apache 2.0](rules/LICENSE.retirejs), with [notice and credit to Erlend Oftedal](rules/NOTICE.retirejs); thanks to the RetireJS maintainers and contributors |

The checked-in Gitleaks snapshot loads 221 content rules, for 228 secret rules including the built-ins, before custom rules or filters. The path-only `pkcs12-file` rule is reported as unsupported for content scanning. Counts can change when you update the snapshot. RetireJS data is used for dependency analysis, not as a secret filter.

The snapshots are pinned to upstream commits. [Rule metadata](rules/rules-metadata.json) and [advisory metadata](rules/advisories-metadata.json) record their repository, revision, SHA-256 hash, and retrieval time. Their licenses and notices are kept in `rules/`.

### How matches are filtered

The scanner applies rule keywords, regex patterns, entropy thresholds, supported regex allowlists, and stopwords. It also skips common placeholders such as `changeme` and `YOUR_API_KEY`, checks that JWT headers decode as JSON, and treats Google client API keys as public configuration. An AWS key ID by itself isn't a complete credential.

JavaScript string escapes are decoded as data while preserving their source location. Gitleaks rules are adapted to Python regexes; crawl_hound doesn't run the Gitleaks engine or claim identical behavior. Git history, path, and commit allowlists aren't applied to downloaded assets. An AND allowlist with an unsupported path or commit condition is skipped as a whole, so dropping that condition cannot suppress unrelated findings. Unsupported upstream rules, if present after an update, are listed in report metadata. RetireJS function extractors aren't executed.

List rules, select a provider, change the confidence threshold, or disable a noisy rule:

```bash
python crawl_hound.py rules
python crawl_hound.py -i ./bundle.js -or 'gitleaks/github-*' -o ./results/github
python crawl_hound.py -i ./bundle.js -mc 0.8 -o ./results/confident
python crawl_hound.py -i ./bundle.js -dr jwt -o ./results/filtered
```

`-or` selects rule IDs or globs, and `-dr` disables rule IDs or globs. Both are repeatable. `-mc` sets minimum confidence from 0 to 1; the default is 0.5. `-ns` disables secret detection, and `-ne` disables endpoint/route analysis.

`-rf FILE.json` adds custom secret rules. The file is a JSON array with `id` and `pattern` for each rule, plus optional `group`, `confidence`, `severity`, `entropy`, and `keywords` fields. `-ig FILE` suppresses finding IDs, fingerprints, or rule IDs listed one per line.

To update the bundled snapshots explicitly:

```bash
python crawl_hound.py update-rules
python crawl_hound.py update-advisories
```

These commands fetch upstream data and its licensing information. Offline analysis uses the local copies and never updates them automatically. You can supply a different local advisory snapshot with `-ad FILE`; the report identifies that file instead of attributing it to the bundled snapshot. A missing or malformed database is a setup error.

## Repeat scans and review decisions

### Cache unchanged analysis

`-ic` reuses completed analysis for unchanged files. `-C` chooses the cache directory; the default is `.jscrawl-cache`.

```bash
python crawl_hound.py -i ./saved-assets -xf -ic -o ./results/first
python crawl_hound.py -i ./saved-assets -xf -ic -o ./results/second
```

Cache keys account for content, rules, advisories, analysis settings, parser versions, and analyzer source. With `-xf`, changes to supported imported dependencies also invalidate their importers. Reports include cache hit and miss counts. Malformed entries are treated as misses. If saving a cache entry fails, completed findings are still reported and `analysis_cache.write_errors` records the failure. Some indexing and source-map work still runs.

### Compare with a baseline

```bash
python crawl_hound.py -i ./new-assets -df ./results/first/results.json -o ./results/changes
```

`-df` reports findings absent from the baseline. Stable identities help avoid treating bundle renames or source-line changes as new findings. Comparison metadata includes new, unchanged, and removed identity counts.

### Save a review

Copy a finding's `id` or `stable_id` from `results.json` and replace `FINDING_ID` below:

```bash
python crawl_hound.py review -r ./results/first/results.json -i FINDING_ID \
  -st false_positive -n 'Reviewed locally' -rdb ./review-decisions.json

python crawl_hound.py -i ./saved-assets -rdb ./review-decisions.json -o ./results/reviewed
```

Review states are `confirmed`, `false_positive`, `ignored`, and `unreviewed`. Secret and endpoint identities remain stable across bundle renames. Code-pattern reviews also include the source path and an expression fingerprint, so marking one occurrence as a false positive won't suppress an unrelated occurrence elsewhere. Moving the expression within the same file preserves its review; changing the expression or source path requires a new review. Older broad code-pattern review IDs aren't automatically applied to the narrower identities. False positives and ignored findings are hidden unless you add `-ir`; a confirmed review records your decision separately from the analyzer's assessment. Keep review databases local if they contain private notes. A review database passed to a scan must already exist. Baselines, review databases, and ignore files are checked before the run starts.

## Reports and CI

| File | Contents |
| --- | --- |
| `results.json` | Findings, confidence, severity, locations, provenance, run settings, and rule/advisory metadata |
| `requests.json` | Extracted and observed request metadata |
| `endpoints.txt`, `routes.txt` | Endpoint and route lists |
| `domains.txt`, `api_domains.txt`, `emails.txt`, `ip_addresses.txt`, `storage_references.txt` | Infrastructure and contact lists |
| `openapi.json` | Partial HTTP OpenAPI 3.0.3 descriptions; requests sharing a path and method retain their observed servers and field names, while unknown schemas stay unspecified |
| `dependencies.json` | Dependency versions and advisory candidates |
| `reviews.json` | Deep-analysis review candidates |
| `sources/`, `source-index.json` | Available original source files and their local mappings |
| `request-graph.json`, `request-graph.dot` | Recorded relationships between pages, scripts, and requests |
| `source-view.html`, `source-view-index.json` | Source navigation and formatted copies when `-bf` is enabled |
| `results.sarif` | SARIF 2.1.0 findings when `-sf` is enabled |

WebSocket requests remain in `requests.json` and the request graph; they aren't exported as HTTP operations in OpenAPI.

For a CI run, export SARIF and choose which findings should cause a nonzero exit:

```bash
python crawl_hound.py -i ./saved-assets -sf -fk secret -fs high -ec 3 -s -o ./results/ci
```

`-fk` selects finding kinds and is repeatable. `-fs` sets a minimum severity. When both are set, a finding must match both. `-ec` sets the finding exit code from 3 to 125; the default is 3. Reviewed false positives and ignored findings don't trigger the policy, even when included for inspection.

| Exit code | Meaning |
| --- | --- |
| `0` | Completed without operational errors or a matching CI finding policy |
| `1` | Setup or configuration failure |
| `2` | Partial crawl or analysis errors, exhausted traversal budgets, or skipped/failed browser scripts, including retained errors from resumed runs |
| `3` by default | Findings matched your enabled CI policy |
| `130` | Interrupted; crawl checkpoints are preserved |

Findings alone don't change the exit code unless you enable a CI finding policy. Operational errors and incomplete analysis keep exit code 2 even when an ignore rule or review hides a finding.

### Redaction and terminal output

Saved reports redact detected credentials and URL query values by default. `-R` exports full values. Downloads, extracted sources, manifests, checkpoints, and readable source views retain original content and can contain sensitive data. Cache files follow the report redaction setting, with a separate full-value profile when `-R` is used.

Terminal findings show filenames, line numbers, and source excerpts, including matched secret values by default. Repeated findings are grouped to reduce noise. Interactive terminals add highlighting and progress bars; redirected output stays plain. Use `-nc` or `NO_COLOR` to disable colors, and `-s` to suppress progress, findings, and the summary. `-silent`, `--silent`, and `-q` are aliases. Setup errors still go to stderr.

Output files are created with private permissions before content is written and then replaced atomically where the filesystem supports it. Graph and readable-source exports respect the per-file size limit too. Keep run outputs, captured traffic, authentication state, and private review notes out of Git.

Maintenance commands (`rules`, `review`, `update-rules`, and `update-advisories`) come first, followed by their options. For example, use `python crawl_hound.py update-rules -o ./rules`; options placed before a maintenance command are rejected.

## Full help

```bash
python crawl_hound.py --full-help
python crawl_hound.py --help
python crawl_hound.py review --help
```

## License

crawl_hound is licensed under [MIT](LICENSE). Bundled Gitleaks and RetireJS data retain the upstream licenses and notices linked above.
