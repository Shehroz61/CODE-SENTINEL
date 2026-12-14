# Opengrep rule inventory for 0.8.2

The engine loads these 32 bundled Python rules from two local files. It does
not download rule packs during a scan. Each report keeps the rule ID. The
following severity comes from rule metadata where present and the native
rule severity otherwise. These are source-pattern and bounded taint checks.
Confirm trust boundaries when reviewing results.

- [Seven Code Sentinel rules](../engine/src/sentinel_engine/adapters/opengrep_rules.yml)
- [25 GitLab MIT rules](../engine/src/sentinel_engine/adapters/opengrep_gitlab.yml) from the [pinned Qodana collection](https://github.com/qodana/opengrep-sast-rules/tree/ef50bd41b9200455901676fa816c9597e5b3b3a0/python). The bundled [license](../engine/src/sentinel_engine/adapters/opengrep_gitlab_LICENSE.txt) preserves upstream terms. Messages and display metadata were shortened.
- Bandit and Gitleaks retain their own rule coverage. See [capability usage and scope](capability-0.8.2.md).

| Rule | CWE | Severity | What it detects |
|---|---:|---|---|
| python-explicit-insecure-cookie | 614 | medium | Cookie explicitly disables Secure |
| python-flask-template-from-input | 1336 | high | Request input used as template source |
| python-jwt-verification-disabled | 347 | high | JWT signature verification disabled |
| python-open-concatenated-path | 22 | medium | Concatenated path passed to open |
| python-tls-context-disables-checks | 295 | high | TLS client context disables verification |
| python-tls-verification-disabled | 295 | medium | Certificate verification disabled |
| python-yaml-unsafe-load | 502 | medium | Unsafe YAML loader |
| python_crypto_rule-cipher-modes | 327 | medium | Use of a broken or risky cryptographic algorithm |
| python_crypto_rule-crypto-cipher-des | 327 | medium | Use of a broken or risky cryptographic algorithm |
| python_crypto_rule-hash-md5 | 327 | medium | Use of a broken or risky cryptographic algorithm |
| python_crypto_rule-hash-sha1 | 327 | medium | Use of a broken or risky cryptographic algorithm |
| python_crypto_rule-hashlib-new-insecure-functions | 327 | medium | Use of a broken or risky cryptographic algorithm |
| python_deserialization_rule-dill | 502 | high | Deserialization of untrusted data |
| python_deserialization_rule-marshal | 502 | high | Deserialization of untrusted data |
| python_deserialization_rule-pickle | 502 | high | Deserialization of untrusted data |
| python_django_rule-django-extra-used | 89 | high | Improper neutralization of special elements used in an SQL Command ('SQL Injection') |
| python_escaping_rule-jinja2-autoescape-false | 116 | medium | Improper encoding or escaping of output |
| python_eval_rule-eval | 95 | high | Improper neutralization of directives in dynamically evaluated code ('Eval Injection') |
| python_exec_rule-exec-used | 78 | high | Improper neutralization of special elements used in an OS command ('OS Command Injection') |
| python_exec_rule-subprocess-popen-shell-true | 78 | high | Improper neutralization of special elements used in an OS Command ('OS Command Injection') |
| python_exec_rule-subprocess-shell-TRUE | 78 | high | Improper neutralization of special elements used in an OS Command ('OS Command Injection') |
| python_file-permissions_rule-general-bad-permission | 732 | medium | Incorrect permission assignment for critical resource |
| python_files_rule-tarfile-unsafe-members | 22 | medium | Improper limitation of a pathname to a restricted directory ('Path Traversal') |
| python_flask_rule-app-debug | 489 | medium | Active debug code |
| python_requests_rule-request-without-timeout | 770 | medium | Allocation of resources without limits or throttling |
| python_sql_rule-hardcoded-sql-expression | 89 | high | Improper neutralization of special elements used in an SQL Command ('SQL Injection') |
| python_ssl_rule-ssl-with-bad-version | 326 | medium | Inadequate Encryption Strength |
| python_ssl_rule-unverified-context | 295 | medium | Improper certificate validation |
| python_tmpdir_rule-mktemp-q | 377 | medium | Insecure temporary file |
| python_xml_rule-etree | 611 | medium | Improper restriction of XML external entity reference |
| python_xml_rule-minidom | 611 | medium | Improper restriction of XML external entity reference |
| python_xml_rule-pulldom | 611 | medium | Improper restriction of XML external entity reference |
