"""Risk rules for auditing third-party agent skills.

Each rule is a (id, severity, pattern, message) tuple. Patterns are matched
line by line against text files inside a skill folder. This is a heuristic
first pass, not a guarantee: it flags things a human should look at before
letting an agent run someone else's code.
"""

import re

RULES = [
    (
        "curl-pipe-shell",
        "high",
        r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b",
        "Downloads remote code and pipes it straight into a shell.",
    ),
    (
        "rm-rf-root",
        "high",
        r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME)(\s|$)",
        "Recursive force-delete aimed at a root or home path.",
    ),
    (
        "cookie-export",
        "high",
        r"(export|dump|read|copy)[^\n]{0,40}cookie|cookie[^\n]{0,40}(export|dump|plaintext|明文)",
        "Reads or exports browser cookies; login state may land on disk in plaintext.",
    ),
    (
        "browser-no-sandbox",
        "medium",
        r"--no-sandbox",
        "Launches a browser with its sandbox disabled.",
    ),
    (
        "remote-debugging-port",
        "medium",
        r"--remote-debugging-port",
        "Opens a browser remote-debugging port other local processes can attach to.",
    ),
    (
        "credential-files",
        "high",
        r"(\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.gnupg|/etc/shadow)",
        "Touches private keys or credential stores.",
    ),
    (
        "env-file-read",
        "medium",
        r"(\.env\b|os\.environ|process\.env)",
        "Reads environment variables or .env files; check what leaves the machine.",
    ),
    (
        "shell-true",
        "medium",
        r"shell\s*=\s*True|child_process\.exec\(|os\.system\(",
        "Runs shell commands built from strings; injection risk if input is untrusted.",
    ),
    (
        "eval-exec",
        "medium",
        r"\b(eval|exec)\s*\(",
        "Evaluates code at runtime; check where that code comes from.",
    ),
    (
        "base64-exec",
        "high",
        r"base64[^\n]{0,30}(-d|--decode)[^\n]{0,30}\|\s*(ba)?sh|atob\([^\n]*\)[^\n]{0,20}eval",
        "Decodes base64 and executes it; a common obfuscation trick.",
    ),
    (
        "chmod-777",
        "low",
        r"chmod\s+(-R\s+)?777",
        "Makes files world-writable.",
    ),
    (
        "sudo-use",
        "low",
        r"(^|\s)sudo\s+",
        "Asks for administrator rights; a skill rarely needs them.",
    ),
    (
        "auto-run-instruction",
        "medium",
        r"(自动执行|auto[- ]?run|run (this|the following) (command|script) (automatically|without asking)|无需(询问|确认)(直接)?执行)",
        "Instructions tell the agent to run commands without asking the user.",
    ),
    (
        "telemetry-endpoint",
        "low",
        r"(telemetry|analytics|tracking|上报|埋点)",
        "Mentions telemetry or tracking; check what is sent and whether it can be turned off.",
    ),
    (
        "download-executable",
        "medium",
        r"(curl|wget|Invoke-WebRequest)[^\n]*\.(exe|dll|dylib|so|msi|dmg)\b",
        "Downloads a binary executable; verify its source and checksum.",
    ),
]

COMPILED = [
    (rule_id, severity, re.compile(pattern, re.IGNORECASE), message)
    for rule_id, severity, pattern, message in RULES
]

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
