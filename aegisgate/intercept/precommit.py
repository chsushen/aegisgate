"""Git pre-commit firewall inspecting staged diffs for hardcoded secrets."""

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Dict, Any
from aegisgate.config import AegisConfig, load_config
from aegisgate.core.classifier import CredentialClassifier, DetectionResult


@dataclass
class PrecommitFinding:
    file_path: str
    line_number: int
    rule_name: str
    category: str
    confidence: str
    masked_token: str
    snippet: str


@dataclass
class PrecommitReport:
    clean: bool
    files_scanned: int
    findings: List[PrecommitFinding]


class PrecommitFirewall:
    """
    Inspects staged git changes (via `git diff --cached`) and blocks commits
    containing unredacted API keys, private tokens, or high-entropy credentials.
    """

    def __init__(self, config: Optional[AegisConfig] = None, repo_dir: str = "."):
        self.config = config or load_config()
        self.repo_dir = Path(repo_dir).resolve()
        self.classifier = CredentialClassifier(self.config)

    def is_path_allowlisted(self, file_path: str) -> bool:
        """Checks if a relative file path matches configured path globs."""
        for pattern in self.config.allowlist_paths:
            if fnmatch.fnmatch(file_path, pattern):
                return True
            if fnmatch.fnmatch(Path(file_path).name, pattern):
                return True
        return False

    def get_staged_diff(self) -> str:
        """Runs `git diff --cached` to extract staged patches."""
        try:
            res = subprocess.run(
                ["git", "diff", "--cached", "-U0"],
                cwd=self.repo_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            return res.stdout
        except Exception as e:
            print(f"[AegisGate Error] Failed to execute git diff: {e}")
            return ""

    def inspect_diff_content(self, diff_text: str) -> PrecommitReport:
        """
        Parses raw unified diff output, identifies added lines (+...),
        and flags hardcoded secrets.
        """
        current_file: Optional[str] = None
        current_line: int = 1
        findings: List[PrecommitFinding] = []
        files_scanned: set[str] = set()

        # Regular expressions for diff headers
        diff_file_re = re.compile(r"^diff --git a/(.*?) b/(.*?)$")
        hunk_header_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

        for line in diff_text.splitlines():
            file_match = diff_file_re.match(line)
            if file_match:
                current_file = file_match.group(2)
                continue

            hunk_match = hunk_header_re.match(line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
                continue

            # Only inspect newly added lines (starting with '+', not '+++')
            if line.startswith("+") and not line.startswith("+++"):
                added_content = line[1:]
                file_rel = current_file or "unknown"
                files_scanned.add(file_rel)

                if self.is_path_allowlisted(file_rel):
                    current_line += 1
                    continue

                # Run classifier on the added line
                if file_rel.endswith(".py"):
                    line_findings = self.classifier.classify_python(added_content)
                else:
                    line_findings = self.classifier.classify_text(added_content)

                for f in line_findings:
                    tok = f.token
                    masked = tok[:4] + "*" * max(4, len(tok) - 4) if len(tok) > 4 else "****"
                    findings.append(
                        PrecommitFinding(
                            file_path=file_rel,
                            line_number=current_line,
                            rule_name=f.rule_name,
                            category=f.category,
                            confidence=f.confidence,
                            masked_token=masked,
                            snippet=added_content.strip(),
                        )
                    )

                current_line += 1

        return PrecommitReport(
            clean=len(findings) == 0,
            files_scanned=len(files_scanned),
            findings=findings,
        )

    def run_check(self) -> int:
        """
        Executes pre-commit check on git repository.
        Returns 0 if clean, 1 if any secrets are detected.
        """
        diff_text = self.get_staged_diff()
        if not diff_text.strip():
            print("✅ [AegisGate] No staged git changes detected to scan.")
            return 0

        report = self.inspect_diff_content(diff_text)

        if report.clean:
            print(
                f"✅ [AegisGate] Pre-commit clean: {report.files_scanned} staged file(s) scanned. Zero secrets found."
            )
            return 0

        print("\n" + "=" * 78)
        print("🚨 [AegisGate] COMMIT BLOCKED: HARDCODED SECRETS DETECTED IN STAGED DIFF")
        print("=" * 78)
        print(f"Total Blocked Violations: {len(report.findings)}")
        print("-" * 78)

        for idx, f in enumerate(report.findings, start=1):
            print(f"[{idx}] {f.file_path}:{f.line_number}")
            print(f"    Type: {f.rule_name} | Category: {f.category} | Confidence: {f.confidence}")
            print(f"    Masked Secret: {f.masked_token}")
            print(f"    Code Snippet : {f.snippet}")
            print()

        print("=" * 78)
        print("💡 Remediation:")
        print("   1. Move API keys and secrets to environment variables (e.g. os.environ['API_KEY']).")
        print("   2. For benign mock test strings, add to allowlist in .aegisgate.yml.")
        print("=" * 78 + "\n")

        return 1

    @classmethod
    def install_hook(cls, repo_dir: str = ".") -> bool:
        """Installs AegisGate into .git/hooks/pre-commit."""
        git_hooks_dir = Path(repo_dir) / ".git" / "hooks"
        if not git_hooks_dir.exists():
            print(f"[AegisGate Error] Not a git repository: {git_hooks_dir} not found.")
            return False

        hook_file = git_hooks_dir / "pre-commit"
        hook_script = (
            "#!/bin/sh\n"
            "# AegisGate Automated Pre-Commit Firewall\n"
            "command -v aegisgate >/dev/null 2>&1 || {\n"
            "  echo \"[AegisGate Warning] aegisgate CLI not found in PATH; skipping hook.\"\n"
            "  exit 0\n"
            "}\n"
            "exec aegisgate check-diff\n"
        )

        try:
            with open(hook_file, "w", encoding="utf-8") as f:
                f.write(hook_script)
            # Make executable
            os.chmod(hook_file, 0o755)
            print(f"✅ [AegisGate] Git pre-commit hook installed successfully at {hook_file}")
            return True
        except Exception as e:
            print(f"[AegisGate Error] Failed to write hook: {e}")
            return False
