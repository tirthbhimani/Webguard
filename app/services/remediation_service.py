"""
app/services/remediation_service.py
===================================
Structured Remediation Center knowledge base.

Covers common web application vulnerability categories with accurate,
beginner-friendly explanations, safe abuse context, vulnerable vs secure
code examples, recommended configurations, official references, and
verification steps.

Note: Generic guidance does NOT automatically fix every occurrence.
Always verify fixes within the specific application context.

Developed by Bhimani Hub.
"""

REMEDIATION_GUIDES: list[dict] = [
    {
        "slug": "sql-injection",
        "title": "SQL Injection",
        "cwe": "CWE-89",
        "owasp": "A03:2021 – Injection",
        "severity_typical": "Critical / High",
        "summary": (
            "SQL Injection occurs when untrusted user input is concatenated directly into a "
            "database query, allowing the input to alter the query's intended structure."
        ),
        "why_it_matters": (
            "Databases typically hold user accounts, business records, and sensitive tokens. "
            "Altering query logic can bypass login checks or expose/modify stored records."
        ),
        "safe_abuse_explanation": (
            "Conceptually, if an application builds a query by gluing user text onto SQL "
            "keywords, special SQL syntax characters in input can be interpreted by the "
            "database engine as commands rather than plain text data."
        ),
        "impact": (
            "Unauthorized reading, modification, or deletion of database records; "
            "authentication bypass; exposure of personal or financial data."
        ),
        "root_cause": (
            "Mixing SQL command structure and untrusted data in the same string instead "
            "of passing data separately as bound parameters."
        ),
        "vulnerable_code": (
            '# UNSAFE: string concatenation mixes data and SQL syntax\n'
            'username = request.args.get("user", "")\n'
            'sql = f"SELECT id, username FROM users WHERE username = \'{username}\'"\n'
            'row = conn.execute(sql).fetchone()'
        ),
        "secure_code": (
            '# SAFE: parameterized query keeps input strictly as data\n'
            'username = request.args.get("user", "")\n'
            'sql = "SELECT id, username FROM users WHERE username = ?"\n'
            'row = conn.execute(sql, (username,)).fetchone()\n\n'
            '# SAFE with SQLAlchemy ORM\n'
            'user = db.session.query(User).filter_by(username=username).first()'
        ),
        "recommended_fix": [
            "Replace all string-formatted or concatenated SQL with parameterized queries / prepared statements.",
            "Prefer ORM methods (such as SQLAlchemy filter_by / filter) for standard queries.",
            "Apply strict input validation (allow-list expected formats such as integers or identifiers).",
            "Follow least-privilege database accounts so the app user cannot drop tables or access unrelated databases.",
        ],
        "config_recommendation": (
            "Run the application DB account with read/write privileges only on required tables "
            "and disable verbose database error messages in production."
        ),
        "verification_steps": [
            "Inspect source code to verify every query touching user input uses bound parameters or ORM bindings.",
            "Run authorized unit/integration tests with special SQL characters (e.g., quotes) and verify they are treated as literal text.",
            "Re-scan the affected endpoint in your authorized lab environment and confirm no SQL error or unexpected query behavior occurs.",
        ],
        "references": [
            ("OWASP SQL Injection Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
            ("MITRE CWE-89", "https://cwe.mitre.org/data/definitions/89.html"),
        ],
    },
    {
        "slug": "cross-site-scripting",
        "title": "Cross-Site Scripting (XSS)",
        "cwe": "CWE-79",
        "owasp": "A03:2021 – Injection",
        "severity_typical": "High / Medium",
        "summary": (
            "Cross-Site Scripting happens when untrusted data is rendered inside a web page "
            "without proper contextual output encoding, allowing browsers to interpret it as script."
        ),
        "why_it_matters": (
            "Browsers trust scripts coming from a site's own origin. Injected script runs inside "
            "a victim's browser with access to the rendered page and user actions."
        ),
        "safe_abuse_explanation": (
            "If user-supplied text (such as a comment, search term, or error message) is placed "
            "straight into raw HTML or JavaScript sinks like `innerHTML`, markup characters like "
            "`<` and `>` can break out of text context and execute unintended script."
        ),
        "impact": (
            "Session hijacking (when cookies lack HttpOnly), unauthorized actions on behalf of "
            "users, credential phishing prompts, or defacement of rendered views."
        ),
        "root_cause": (
            "Disabling template auto-escaping (`|safe`, `Markup()`), writing untrusted strings "
            "via `innerHTML`, or inserting user input into inline JS/event attributes."
        ),
        "vulnerable_code": (
            '// UNSAFE browser DOM sink\n'
            'banner.innerHTML = "Error: " + errorMessage;\n\n'
            '<!-- UNSAFE Jinja template -->\n'
            '<div>{{ user_comment | safe }}</div>'
        ),
        "secure_code": (
            '// SAFE: textContent treats content strictly as plain text\n'
            'banner.textContent = "Error: " + errorMessage;\n\n'
            '<!-- SAFE: Jinja2 auto-escapes by default -->\n'
            '<div>{{ user_comment }}</div>'
        ),
        "recommended_fix": [
            "Rely on Jinja2/template auto-escaping and avoid `|safe` unless HTML is sanitized with a vetted library.",
            "In JavaScript, prefer `textContent` / `createElement()` over `innerHTML` or `document.write()`.",
            "Deploy a Content Security Policy (CSP) header as defense-in-depth to restrict script sources.",
            "Mark session cookies `HttpOnly` so JavaScript cannot read session identifiers.",
        ],
        "config_recommendation": (
            "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        ),
        "verification_steps": [
            "Confirm untrusted strings render as literal characters (not interpreted HTML tags) in the browser DOM.",
            "Audit templates for `|safe`, `Markup(`, and JS files for `innerHTML` / `outerHTML`.",
            "Verify CSP and `HttpOnly` cookie attributes appear in HTTP response headers.",
        ],
        "references": [
            ("OWASP XSS Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"),
            ("MITRE CWE-79", "https://cwe.mitre.org/data/definitions/79.html"),
        ],
    },
    {
        "slug": "csrf",
        "title": "Cross-Site Request Forgery (CSRF)",
        "cwe": "CWE-352",
        "owasp": "A01:2021 – Broken Access Control",
        "severity_typical": "Medium / High",
        "summary": (
            "CSRF tricks a logged-in user's browser into sending an unintended state-changing "
            "request (like changing settings or deleting data) to a trusted application."
        ),
        "why_it_matters": (
            "Browsers automatically attach session cookies to requests targeting a domain. "
            "Without a per-session anti-CSRF token or SameSite protection, the server cannot tell "
            "if the user intentionally submitted the action."
        ),
        "safe_abuse_explanation": (
            "An attacker's webpage could contain a hidden auto-submitting form targeting a "
            "state-changing endpoint of a site where the victim is signed in."
        ),
        "impact": (
            "Unauthorized account updates, data deletion, email/password changes, or triggering "
            "sensitive administrative actions."
        ),
        "root_cause": (
            "State-changing routes accepting GET requests or lacking anti-CSRF token verification "
            "and `SameSite` cookie attributes."
        ),
        "vulnerable_code": (
            '<!-- UNSAFE: state change via GET or POST without CSRF token -->\n'
            '<form method="POST" action="/targets/1/delete">\n'
            '  <button type="submit">Delete</button>\n'
            '</form>'
        ),
        "secure_code": (
            '<!-- SAFE: POST with Flask-WTF CSRF token -->\n'
            '<form method="POST" action="/targets/1/delete">\n'
            '  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">\n'
            '  <button type="submit">Delete</button>\n'
            '</form>'
        ),
        "recommended_fix": [
            "Enable Flask-WTF `CSRFProtect(app)` globally and include CSRF tokens in every POST/PUT/DELETE form.",
            "Never perform state-changing operations via HTTP GET requests.",
            "Configure session cookies with `SameSite=Lax` (or `Strict` where compatible).",
            "For critical actions (password change, account delete), require re-authentication.",
        ],
        "config_recommendation": (
            "WTF_CSRF_ENABLED = True\nSESSION_COOKIE_SAMESITE = 'Lax'\nSESSION_COOKIE_HTTPONLY = True"
        ),
        "verification_steps": [
            "Submit a POST request without a CSRF token (or with an invalid token) and confirm the server returns HTTP 400.",
            "Inspect response `Set-Cookie` header to verify `SameSite=Lax` or `Strict` is present.",
        ],
        "references": [
            ("OWASP CSRF Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"),
            ("MITRE CWE-352", "https://cwe.mitre.org/data/definitions/352.html"),
        ],
    },
    {
        "slug": "missing-security-headers",
        "title": "Missing Security Headers",
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity_typical": "Low / Medium",
        "summary": (
            "HTTP security headers instruct browsers to enable built-in protections against "
            "clickjacking, MIME-type sniffing, cross-origin leaks, and script injection."
        ),
        "why_it_matters": (
            "Missing headers remove low-cost defense-in-depth layers, increasing the impact of "
            "other flaws like XSS or UI redressing."
        ),
        "safe_abuse_explanation": (
            "Without `X-Frame-Options` or CSP `frame-ancestors`, a page may be embedded in an "
            "invisible frame to trick users into unintended clicks. Without `X-Content-Type-Options: nosniff`, "
            "browsers may misinterpret non-script files."
        ),
        "impact": (
            "Clickjacking, reduced mitigation against XSS, MIME sniffing, or leaking full URLs "
            "via the `Referer` header."
        ),
        "root_cause": (
            "Default web framework responses often omit hardening headers until explicitly configured."
        ),
        "vulnerable_code": (
            '# UNSAFE: default Flask app sets no security headers\n'
            'app = Flask(__name__)\n'
            '@app.route("/")\n'
            'def index():\n'
            '    return render_template("dashboard.html")'
        ),
        "secure_code": (
            '# SAFE: attach baseline security headers to every response\n'
            '@app.after_request\n'
            'def add_security_headers(response):\n'
            '    response.headers["X-Content-Type-Options"] = "nosniff"\n'
            '    response.headers["X-Frame-Options"] = "DENY"\n'
            '    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"\n'
            '    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"\n'
            '    return response'
        ),
        "recommended_fix": [
            "Add `X-Content-Type-Options: nosniff` to stop MIME sniffing.",
            "Add `X-Frame-Options: DENY` (and CSP `frame-ancestors 'none'`) to block clickjacking.",
            "Set `Referrer-Policy: strict-origin-when-cross-origin` to limit cross-origin referrer leakage.",
            "Enable `Strict-Transport-Security` (HSTS) when serving over HTTPS.",
        ],
        "config_recommendation": (
            "Apply headers centrally via reverse proxy (Nginx/Apache) or Flask `@app.after_request`."
        ),
        "verification_steps": [
            "Inspect HTTP response headers using browser DevTools or `curl -I` and verify each configured header is returned.",
            "Ensure any added CSP does not break legitimate scripts, styles, or charts.",
        ],
        "references": [
            ("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/"),
            ("MITRE CWE-693", "https://cwe.mitre.org/data/definitions/693.html"),
        ],
    },
    {
        "slug": "insecure-cookie-configuration",
        "title": "Insecure Cookie Configuration",
        "cwe": "CWE-614",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity_typical": "Medium / Low",
        "summary": (
            "Session cookies missing `HttpOnly`, `Secure`, or `SameSite` flags are more exposed "
            "to theft via script injection, unencrypted HTTP, or cross-site requests."
        ),
        "why_it_matters": (
            "Session cookies authenticate a user on every request. Exposing a session cookie "
            "can allow impersonation without knowing the user's password."
        ),
        "safe_abuse_explanation": (
            "If `HttpOnly` is missing, any XSS flaw can read `document.cookie`. If `Secure` is "
            "missing on an HTTPS site, a downgrade request over HTTP may transmit the cookie in cleartext."
        ),
        "impact": (
            "Increased likelihood of session hijacking and CSRF attacks."
        ),
        "root_cause": (
            "Relying on default cookie flags without explicitly enabling hardening options."
        ),
        "vulnerable_code": (
            '# UNSAFE: cookie flags left permissive\n'
            'SESSION_COOKIE_HTTPONLY = False\n'
            'SESSION_COOKIE_SECURE = False\n'
            'SESSION_COOKIE_SAMESITE = None'
        ),
        "secure_code": (
            '# SAFE: hardened cookie settings (enable Secure over HTTPS)\n'
            'SESSION_COOKIE_HTTPONLY = True\n'
            'SESSION_COOKIE_SAMESITE = "Lax"\n'
            'SESSION_COOKIE_SECURE = True  # when served via HTTPS\n'
            'REMEMBER_COOKIE_HTTPONLY = True\n'
            'REMEMBER_COOKIE_SAMESITE = "Lax"'
        ),
        "recommended_fix": [
            "Always set `HttpOnly=True` on session and remember-me cookies.",
            "Set `SameSite='Lax'` (or `'Strict'`) to reduce CSRF exposure.",
            "Set `Secure=True` in all HTTPS production deployments.",
        ],
        "config_recommendation": (
            "Enforce HTTPS via TLS at the reverse proxy and set HSTS before turning on `Secure` cookies."
        ),
        "verification_steps": [
            "Sign in and inspect the `Set-Cookie` header in browser DevTools → Application → Cookies.",
            "Confirm `HttpOnly`, `SameSite`, and (on HTTPS) `Secure` checkboxes are enabled.",
        ],
        "references": [
            ("OWASP Session Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"),
            ("MITRE CWE-614", "https://cwe.mitre.org/data/definitions/614.html"),
        ],
    },
    {
        "slug": "broken-authentication",
        "title": "Broken Authentication",
        "cwe": "CWE-287",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "severity_typical": "Critical / High",
        "summary": (
            "Weaknesses in login, password storage, registration validation, session lifecycle, "
            "or account recovery that allow unauthorized access."
        ),
        "why_it_matters": (
            "Authentication is the primary gate protecting user accounts and sensitive data."
        ),
        "safe_abuse_explanation": (
            "Weak passwords, missing rate limiting, or revealing whether a username exists can "
            "make automated credential guessing and account takeover significantly easier."
        ),
        "impact": (
            "Account takeover, privilege escalation, unauthorized security actions."
        ),
        "root_cause": (
            "Storing weak/plaintext hashes, accepting short passwords, revealing distinct error "
            "messages for unknown user vs wrong password, or omitting logout/session rotation."
        ),
        "vulnerable_code": (
            '# UNSAFE: reveals whether account exists + plaintext compare\n'
            'if not user:\n'
            '    return "Username does not exist"\n'
            'if user.password != password:\n'
            '    return "Wrong password for that user"'
        ),
        "secure_code": (
            '# SAFE: hashed password verification + generic message\n'
            'if user is None or not user.check_password(password):\n'
            '    flash("Invalid username or password.", "danger")\n'
            '    return render_template("auth/login.html", form=form)'
        ),
        "recommended_fix": [
            "Hash passwords with strong adaptive algorithms (Werkzeug PBKDF2/scrypt, Argon2, or bcrypt).",
            "Return generic authentication error messages to reduce user enumeration.",
            "Validate password length/strength and email format during registration.",
            "Require current password confirmation before changing account password.",
        ],
        "config_recommendation": (
            "Use a cryptographically random `SECRET_KEY` from environment variables in production "
            "and enforce rate limiting on login endpoints."
        ),
        "verification_steps": [
            "Verify invalid username and wrong password produce identical error responses.",
            "Confirm database stores salted hashes only (never plaintext passwords).",
            "Verify weak passwords (<8 chars) and invalid emails are rejected.",
        ],
        "references": [
            ("OWASP Authentication Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"),
            ("MITRE CWE-287", "https://cwe.mitre.org/data/definitions/287.html"),
        ],
    },
    {
        "slug": "broken-access-control",
        "title": "Broken Access Control / IDOR",
        "cwe": "CWE-284",
        "owasp": "A01:2021 – Broken Access Control",
        "severity_typical": "High / Critical",
        "summary": (
            "Access control flaws allow users to view, modify, or delete resources owned by "
            "other users or restricted to higher privileges (including IDOR)."
        ),
        "why_it_matters": (
            "Even with strong login security, missing ownership checks let an authenticated user "
            "access another user's private targets, scans, vulnerabilities, or evidence."
        ),
        "safe_abuse_explanation": (
            "Changing a numeric identifier in a URL (e.g., `/scans/12` → `/scans/13`) should be "
            "rejected if the record does not belong to the requesting user."
        ),
        "impact": (
            "Cross-user data leakage, unauthorized modification or deletion of records."
        ),
        "root_cause": (
            "Checking only `@login_required` without verifying record ownership or user role on "
            "every single request handler."
        ),
        "vulnerable_code": (
            '# UNSAFE: checks login, but not ownership (IDOR)\n'
            '@app.route("/scans/<int:scan_id>")\n'
            '@login_required\n'
            'def view_scan(scan_id):\n'
            '    scan = db.get_or_404(Scan, scan_id)\n'
            '    return render_template("scans/detail.html", scan=scan)'
        ),
        "secure_code": (
            '# SAFE: verifies ownership against current_user.id\n'
            '@app.route("/scans/<int:scan_id>")\n'
            '@login_required\n'
            'def view_scan(scan_id):\n'
            '    scan = db.get_or_404(Scan, scan_id)\n'
            '    target = Target.query.filter_by(\n'
            '        id=scan.target_id, user_id=current_user.id\n'
            '    ).first_or_404()\n'
            '    return render_template("scans/detail.html", scan=scan, target=target)'
        ),
        "recommended_fix": [
            "Enforce server-side ownership checks on every object read, update, download, and delete route.",
            "Enforce admin-only role checks (`current_user.is_admin`) on administrative endpoints.",
            "Deny by default when permissions cannot be verified.",
        ],
        "config_recommendation": (
            "Write automated tests verifying User A receives 403/404 when requesting User B's IDs."
        ),
        "verification_steps": [
            "Log in as two separate accounts in a local test environment and attempt to access the other account's target, scan, vulnerability, and evidence IDs.",
            "Confirm HTTP 403 or 404 is returned in every case.",
        ],
        "references": [
            ("OWASP Authorization Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html"),
            ("MITRE CWE-639 (IDOR)", "https://cwe.mitre.org/data/definitions/639.html"),
        ],
    },
    {
        "slug": "security-misconfiguration",
        "title": "Security Misconfiguration & Directory Exposure",
        "cwe": "CWE-16",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity_typical": "Medium / Low",
        "summary": (
            "Insecure default settings, exposed debug pages, open directory listings, unused open "
            "ports, or overly verbose error messages."
        ),
        "why_it_matters": (
            "Misconfigurations often reveal internal file paths, framework versions, or unnecessary "
            "network services that lower the effort required to find weaknesses."
        ),
        "safe_abuse_explanation": (
            "If Flask debug mode is accidentally enabled on a public server, exceptions display "
            "full source code and stack traces. Directory listings expose backups or internal files."
        ),
        "impact": (
            "Information disclosure, broader attack surface, or potential unauthorized access via "
            "default credentials/services."
        ),
        "root_cause": (
            "Deploying development defaults, skipping server hardening checklists, or leaving "
            "unneeded services reachable."
        ),
        "vulnerable_code": (
            '# UNSAFE in production\n'
            'app.run(host="0.0.0.0", port=5000, debug=True)'
        ),
        "secure_code": (
            '# SAFE: debug off, localhost or reverse-proxy WSGI in production\n'
            'class ProductionConfig(Config):\n'
            '    DEBUG = False\n'
            '    SESSION_COOKIE_SECURE = True\n'
            '# Use custom error handlers (403/404/500) that hide tracebacks.'
        ),
        "recommended_fix": [
            "Disable `DEBUG` mode and interactive debuggers outside local development.",
            "Disable directory indexing (`Options -Indexes` in Apache, `autoindex off;` in Nginx).",
            "Restrict unnecessary open ports using host firewalls.",
            "Return generic error pages in production instead of stack traces.",
        ],
        "config_recommendation": (
            "Maintain separate Development, Testing, and Production configurations driven by environment variables."
        ),
        "verification_steps": [
            "Request a non-existent URL and verify a clean error page appears without stack traces.",
            "Confirm `FLASK_ENV=production` disables debug mode and rejects fallback `SECRET_KEY`.",
        ],
        "references": [
            ("OWASP Security Misconfiguration (A05:2021)", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
            ("MITRE CWE-16", "https://cwe.mitre.org/data/definitions/16.html"),
        ],
    },
    {
        "slug": "sensitive-information-exposure",
        "title": "Sensitive Information & Server Disclosure",
        "cwe": "CWE-200",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity_typical": "Medium / Low",
        "summary": (
            "Exposing secrets, API keys, database files, stack traces, or detailed server version "
            "banners through responses, source repositories, or logs."
        ),
        "why_it_matters": (
            "Exposed secrets (`.env`, session keys, API keys) can compromise an entire application "
            "even without exploiting any code bug."
        ),
        "safe_abuse_explanation": (
            "Committing `.env` to Git, returning `Server: Werkzeug/3.0.6 Python/3.10.11`, or "
            "displaying API keys on a health page gives observers unnecessary sensitive details."
        ),
        "impact": (
            "Credential/key compromise, easier fingerprinting of vulnerable software versions."
        ),
        "root_cause": (
            "Hardcoding secrets, missing `.gitignore` entries, or failing to redact sensitive "
            "fields from API responses and logs."
        ),
        "vulnerable_code": (
            '# UNSAFE: exposing API key and hardcoded fallback secret\n'
            'return jsonify({"zap_api_key": app.config["ZAP_API_KEY"]})'
        ),
        "secure_code": (
            '# SAFE: report only boolean presence, never the secret value\n'
            'return jsonify({"api_key_configured": bool(app.config.get("ZAP_API_KEY"))})'
        ),
        "recommended_fix": [
            "Keep secrets in `.env` (gitignored) and provide placeholders only in `.env.example`.",
            "Strip or suppress detailed `Server` / `X-Powered-By` headers at the reverse proxy.",
            "Never return raw exception details, filesystem paths, or tokens to end users.",
        ],
        "config_recommendation": (
            "In Nginx: `server_tokens off;`. Review `git status` and diffs before every commit."
        ),
        "verification_steps": [
            "Check `.gitignore` ignores `.env`, `*.db`, `instance/`, and `evidence/`.",
            "Confirm System Health and API JSON responses never include secret values.",
        ],
        "references": [
            ("OWASP Secrets Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"),
            ("MITRE CWE-200", "https://cwe.mitre.org/data/definitions/200.html"),
        ],
    },
    {
        "slug": "weak-tls-configuration",
        "title": "Weak TLS Configuration",
        "cwe": "CWE-326",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity_typical": "Medium",
        "summary": (
            "Serving an application over unencrypted HTTP in production or allowing outdated "
            "TLS protocols (TLS 1.0/1.1) and weak cipher suites."
        ),
        "why_it_matters": (
            "Without modern TLS, credentials, session cookies, and assessment reports can be "
            "intercepted or tampered with in transit."
        ),
        "safe_abuse_explanation": (
            "On shared networks, unencrypted traffic can be passively observed or modified between "
            "the browser and server."
        ),
        "impact": (
            "Eavesdropping, session theft, or man-in-the-middle tampering."
        ),
        "root_cause": (
            "Missing HTTPS termination or retaining legacy TLS protocol compatibility defaults."
        ),
        "vulnerable_code": (
            '# UNSAFE reverse proxy config\n'
            'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n'
            '# Missing HTTP -> HTTPS redirect and HSTS header'
        ),
        "secure_code": (
            '# SAFE reverse proxy config (Nginx example)\n'
            'ssl_protocols TLSv1.2 TLSv1.3;\n'
            'ssl_prefer_server_ciphers on;\n'
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
        ),
        "recommended_fix": [
            "Terminate HTTPS with a valid certificate at a reverse proxy (Nginx, Caddy, IIS).",
            "Allow TLS 1.2 and TLS 1.3 only; disable SSLv3, TLS 1.0, and TLS 1.1.",
            "Redirect HTTP traffic to HTTPS and enable HSTS once HTTPS is verified.",
        ],
        "config_recommendation": (
            "Note: Localhost development (`http://127.0.0.1:5000`) is acceptable for local labs, "
            "but never expose Flask's dev server directly to public networks."
        ),
        "verification_steps": [
            "Verify HTTPS endpoint negotiates TLS 1.2 or TLS 1.3 only.",
            "Confirm HTTP redirects cleanly to HTTPS and HSTS header is present.",
        ],
        "references": [
            ("OWASP Transport Layer Security Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"),
            ("MITRE CWE-326", "https://cwe.mitre.org/data/definitions/326.html"),
        ],
    },
    {
        "slug": "path-traversal",
        "title": "Path Traversal",
        "cwe": "CWE-22",
        "owasp": "A01:2021 – Broken Access Control",
        "severity_typical": "High / Critical",
        "summary": (
            "Path Traversal occurs when user-controlled filenames or paths can escape an intended "
            "storage directory using sequences like `../`."
        ),
        "why_it_matters": (
            "If file reads or writes are not confined to a base directory, sensitive configuration "
            "or system files outside that folder may be exposed or overwritten."
        ),
        "safe_abuse_explanation": (
            "Joining an unvalidated filename directly to a folder path allows relative directory "
            "segments to climb above the allowed root directory."
        ),
        "impact": (
            "Reading sensitive files (`.env`, keys, DB files) or writing files into unintended locations."
        ),
        "root_cause": (
            "Trusting client-supplied filenames or relative paths without canonical containment checks."
        ),
        "vulnerable_code": (
            '# UNSAFE: direct join allows ../ traversal\n'
            'file_path = os.path.join("/var/evidence", request.args["name"])\n'
            'return send_file(file_path)'
        ),
        "secure_code": (
            '# SAFE: strip dirs, generate UUID filename, verify containment\n'
            'base = Path(evidence_dir).resolve()\n'
            'candidate = (base / Path(stored_name).name).resolve()\n'
            'candidate.relative_to(base)  # raises ValueError if outside base\n'
            'return send_file(candidate, as_attachment=True)'
        ),
        "recommended_fix": [
            "Never use raw user filenames directly on disk; map stored files to server-generated UUID names.",
            "Resolve both base directory and target path with `Path.resolve()` and enforce `relative_to(base)`.",
            "Serve downloads with `as_attachment=True` and verified ownership checks.",
        ],
        "config_recommendation": (
            "Store uploaded files outside `static/` so the web server never serves them directly."
        ),
        "verification_steps": [
            "Write automated tests passing `../secret.txt` or `..\\windows\\win.ini` and confirm ValueError/404 is returned.",
        ],
        "references": [
            ("OWASP Path Traversal", "https://owasp.org/www-community/attacks/Path_Traversal"),
            ("MITRE CWE-22", "https://cwe.mitre.org/data/definitions/22.html"),
        ],
    },
    {
        "slug": "insecure-file-upload",
        "title": "Insecure File Upload",
        "cwe": "CWE-434",
        "owasp": "A04:2021 – Insecure Design",
        "severity_typical": "High / Medium",
        "summary": (
            "Accepting uploaded files without validating extensions, file size, content signatures, "
            "and safe storage locations."
        ),
        "why_it_matters": (
            "Malicious or disguised uploads can exhaust disk space, render active content (HTML/JS), "
            "or lead to execution if placed in an executable web directory."
        ),
        "safe_abuse_explanation": (
            "Renaming an HTML or binary file to `.png` bypasses naive extension checks if the server "
            "does not verify file magic bytes or store uploads outside the web root."
        ),
        "impact": (
            "Stored XSS (via HTML/SVG), denial of service (oversized uploads), or malware distribution."
        ),
        "root_cause": (
            "Missing allow-lists, missing size caps, trusting client MIME headers, or serving uploads inline."
        ),
        "vulnerable_code": (
            '# UNSAFE: saves original filename with no checks inside static/\n'
            'f = request.files["file"]\n'
            'f.save(f"static/uploads/{f.filename}")'
        ),
        "secure_code": (
            '# SAFE: extension allow-list, size limit, magic-byte check, UUID name\n'
            'ALLOWED = {"png", "jpg", "jpeg", "gif", "pdf", "txt"}\n'
            'if ext not in ALLOWED or len(content) > 5 * 1024 * 1024:\n'
            '    raise ValueError("Invalid file")\n'
            '# Validate magic bytes & save under instance/evidence/<uuid>.<ext>'
        ),
        "recommended_fix": [
            "Enforce a strict extension allow-list (never rely on a block-list alone).",
            "Enforce both Flask `MAX_CONTENT_LENGTH` and per-service byte size caps.",
            "Validate magic bytes/signatures for images and PDFs; reject null bytes in text files.",
            "Store uploads outside the public static directory with UUID filenames and download via authenticated routes.",
        ],
        "config_recommendation": (
            "MAX_CONTENT_LENGTH = 6 * 1024 * 1024  # 6 MB request ceiling"
        ),
        "verification_steps": [
            "Attempt uploading a `.js` or `.html` file and confirm rejection.",
            "Attempt uploading a text file renamed to `.png` and confirm magic-byte validation rejects it.",
            "Attempt uploading a file larger than 5 MB and confirm rejection.",
        ],
        "references": [
            ("OWASP File Upload Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"),
            ("MITRE CWE-434", "https://cwe.mitre.org/data/definitions/434.html"),
        ],
    },
    {
        "slug": "ssrf",
        "title": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "owasp": "A10:2021 – Server-Side Request Forgery",
        "severity_typical": "High / Critical",
        "summary": (
            "SSRF allows a user to influence a server-side HTTP client into sending requests to "
            "unintended internal or external destinations."
        ),
        "why_it_matters": (
            "Servers often have network access to internal admin interfaces, localhost services, "
            "or cloud metadata endpoints unreachable from the outside."
        ),
        "safe_abuse_explanation": (
            "If an application accepts an arbitrary API URL (such as an unvalidated scanner endpoint), "
            "it may leak API keys or probe internal network services."
        ),
        "impact": (
            "Internal service discovery, credential/API-key leakage, or access to restricted admin APIs."
        ),
        "root_cause": (
            "Making outbound requests using unvalidated URLs supplied by users or loose config."
        ),
        "vulnerable_code": (
            '# UNSAFE: sends API key to whatever URL is configured\n'
            'requests.get(f"{base_url}/JSON/core/view/version/", params={"apikey": api_key})'
        ),
        "secure_code": (
            '# SAFE: strictly restrict ZAP API URL to localhost/loopback\n'
            'def is_localhost_url(url: str) -> bool:\n'
            '    parsed = urlparse(url)\n'
            '    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in ("localhost", "127.0.0.1", "::1")\n\n'
            'if not is_localhost_url(base_url):\n'
            '    raise ValueError("Only localhost URLs are permitted.")'
        ),
        "recommended_fix": [
            "Validate URL schemes (`http`/`https` only) and enforce strict host allow-lists.",
            "For local integrations like OWASP ZAP, allow only `localhost`, `127.0.0.1`, or `::1`.",
            "Block private/link-local metadata IPs when fetching remote resources on behalf of users.",
        ],
        "config_recommendation": (
            "Keep `ZAP_BASE_URL=http://localhost:8080` and bind ZAP API to loopback only."
        ),
        "verification_steps": [
            "Test configuring a non-localhost ZAP URL in unit tests and verify it is blocked before any network call.",
        ],
        "references": [
            ("OWASP SSRF Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
            ("MITRE CWE-918", "https://cwe.mitre.org/data/definitions/918.html"),
        ],
    },
]


def get_all_guides() -> list[dict]:
    return REMEDIATION_GUIDES


def get_guide_by_slug(slug: str) -> dict | None:
    for g in REMEDIATION_GUIDES:
        if g["slug"] == slug:
            return g
    return None


def find_guide_for_vulnerability(vuln) -> dict | None:
    """Best-effort match from a Vulnerability record to the most relevant guide."""
    text = f"{vuln.name or ''} {vuln.category or ''} {vuln.cwe_id or ''}".lower()
    if "cwe-89" in text or "sql" in text:
        return get_guide_by_slug("sql-injection")
    if "cwe-79" in text or "xss" in text or "cross-site scripting" in text or "cross site scripting" in text:
        return get_guide_by_slug("cross-site-scripting")
    if "cwe-352" in text or "csrf" in text or "cross-site request forgery" in text:
        return get_guide_by_slug("csrf")
    if "cookie" in text or "cwe-614" in text or "httponly" in text or "samesite" in text:
        return get_guide_by_slug("insecure-cookie-configuration")
    if "header" in text or "csp" in text or "x-frame" in text or "clickjacking" in text or "cwe-693" in text:
        return get_guide_by_slug("missing-security-headers")
    if "tls" in text or "ssl" in text or "hsts" in text or "cwe-326" in text:
        return get_guide_by_slug("weak-tls-configuration")
    if "traversal" in text or "cwe-22" in text:
        return get_guide_by_slug("path-traversal")
    if "upload" in text or "cwe-434" in text:
        return get_guide_by_slug("insecure-file-upload")
    if "ssrf" in text or "cwe-918" in text:
        return get_guide_by_slug("ssrf")
    if "auth" in text or "password" in text or "session" in text or "cwe-287" in text:
        return get_guide_by_slug("broken-authentication")
    if "access control" in text or "idor" in text or "cwe-284" in text or "cwe-639" in text:
        return get_guide_by_slug("broken-access-control")
    if "banner" in text or "server" in text or "disclosure" in text or "secret" in text or "cwe-200" in text:
        return get_guide_by_slug("sensitive-information-exposure")
    if "directory" in text or "port" in text or "misconfig" in text or "cwe-16" in text:
        return get_guide_by_slug("security-misconfiguration")
    return None
