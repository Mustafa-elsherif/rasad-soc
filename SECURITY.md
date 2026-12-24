# Security

Please report a vulnerability privately through [GitHub's advisory form](https://github.com/Mustafa-elsherif/rasad-soc/security/advisories/new).

- **Hostile input.** The recordings are attacks. Events are read as JSON only, lines over 8 MB are skipped, YAML is loaded with `safe_load`, and nothing in an event is executed or written anywhere but the results.
- **Regular expressions.** Rule regexes run on Python's backtracking engine, so a rule set from an untrusted source could be slow on purpose; only load rules you trust.
- **Pinned sources.** Both sources are fetched with git at fixed commits, which checks every object's hash.
- **The page.** A strict content security policy, no third-party requests, no storage.
- **The pipeline.** Actions pinned to full commits, no persisted checkout token, CodeQL, pip-audit and Dependabot.
