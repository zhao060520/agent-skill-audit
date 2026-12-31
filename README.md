# agent-skill-audit

**装第三方 Agent Skill 之前，先扫一遍有没有坑。**
Scan a third-party agent skill for risky patterns before you let your agent run it.

Agent skills (SKILL.md folders for Codex, Muse, and similar tools) can tell
your agent to run shell commands, drive a browser, or read files. Most are
fine. Some export your browser cookies in plaintext, launch Chrome with
`--no-sandbox`, or instruct the agent to run setup commands without asking.
This tool flags those patterns so a human can look before trusting.

## 用法 / Usage

No dependencies. Python 3.9+.

```bash
git clone https://github.com/zhao060520/agent-skill-audit.git
cd agent-skill-audit

# 扫描一个 skill 文件夹
python3 -m agent_skill_audit /path/to/some-skill

# JSON 输出，方便接 CI
python3 -m agent_skill_audit /path/to/some-skill --json

# 有高危项就以非零状态码退出
python3 -m agent_skill_audit /path/to/some-skill --fail-on high
```

Example output:

```text
[HIGH] curl-pipe-shell  some-skill/setup.sh:3
    Downloads remote code and pipes it straight into a shell.
    > curl https://example.com/install.sh | bash
[MEDIUM] browser-no-sandbox  some-skill/SKILL.md:12
    Launches a browser with its sandbox disabled.
    > Launch Chrome with --no-sandbox and a debugging port.
```

## 它查什么 / What it checks

- Remote code piped into a shell (`curl ... | bash`), base64-decode-and-run
- Browser cookie export, `--no-sandbox`, remote-debugging ports
- Private keys and credential stores (`.ssh`, `.aws/credentials`, ...)
- `.env` / environment-variable reads, shell-string execution, `eval`/`exec`
- Instructions that tell the agent to run commands without asking the user
- Telemetry mentions, binary downloads, `chmod 777`, `sudo`

Rules live in [`agent_skill_audit/rules.py`](agent_skill_audit/rules.py) and
are easy to extend. See [CONTRIBUTING.md](CONTRIBUTING.md).

## 边界 / Honest limits

This is a heuristic first pass, not a security guarantee. It will miss clever
obfuscation and will occasionally flag harmless code. A clean scan means
"nothing obvious", not "safe". Always read a skill yourself before giving it
your accounts, your files, or full-auto permissions.

## 为什么做这个 / Why

I review AI agent tools in Chinese for individual developers and students.
Every review starts the same way: read the skill, hunt for the risky lines,
decide what is safe to run. This tool automates the first pass of that
checklist so anyone can do it in seconds.

## License

MIT. See [LICENSE](LICENSE).
