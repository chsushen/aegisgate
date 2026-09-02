"""Command-Line Interface (CLI) entrypoints for AegisGate."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional

from aegisgate.config import AegisConfig, load_config
from aegisgate.core.classifier import CredentialClassifier
from aegisgate.policy.redaction import RedactionEngine, IntegrityCorruptionError
from aegisgate.intercept.precommit import PrecommitFirewall


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegisgate",
        description="🛡️ AegisGate: Local-first, zero-leak AST & Shannon entropy security proxy and Git firewall.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a file, directory, or stdin for credentials")
    scan_parser.add_argument(
        "target",
        nargs="?",
        default="-",
        help="Path to file, directory, or '-' for stdin (default: -)",
    )
    scan_parser.add_argument(
        "--format",
        "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    scan_parser.add_argument(
        "--mode",
        "-m",
        choices=["mask", "block"],
        default=None,
        help="Action: mask (redact) or block (exit 1 if secrets found)",
    )
    scan_parser.add_argument(
        "--threshold",
        "-t",
        type=float,
        default=None,
        help="Custom Shannon entropy threshold (e.g. 4.2)",
    )
    scan_parser.add_argument(
        "--config",
        "-c",
        type=str,
        default=None,
        help="Path to .aegisgate.yml config file",
    )
    scan_parser.add_argument(
        "--in-place",
        "-i",
        action="store_true",
        help="Overwrite target file with redacted content (mask mode only)",
    )

    # 2. Serve command (Reverse Proxy)
    serve_parser = subparsers.add_parser("serve", help="Launch OpenAI-compatible security proxy")
    serve_parser.add_argument("--host", type=str, default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    serve_parser.add_argument("--port", "-p", type=int, default=8080, help="Port (default: 8080)")
    serve_parser.add_argument(
        "--upstream",
        "-u",
        type=str,
        default=None,
        help="Upstream LLM API endpoint (default: https://api.openai.com)",
    )
    serve_parser.add_argument(
        "--mode",
        "-m",
        choices=["mask", "block"],
        default=None,
        help="Proxy action on secret detection: 'mask' or 'block'",
    )
    serve_parser.add_argument(
        "--config",
        "-c",
        type=str,
        default=None,
        help="Path to .aegisgate.yml config file",
    )

    # 3. Init-hook command (Git pre-commit installation)
    hook_parser = subparsers.add_parser("init-hook", help="Install Git pre-commit security hook in current repository")
    hook_parser.add_argument(
        "--repo",
        "-r",
        type=str,
        default=".",
        help="Target git repository directory (default: .)",
    )

    # 4. Check-diff command (Git pre-commit verification)
    diff_parser = subparsers.add_parser("check-diff", help="Inspect staged git diff for credentials")
    diff_parser.add_argument(
        "--repo",
        "-r",
        type=str,
        default=".",
        help="Target git repository directory (default: .)",
    )

    # 5. Heal command (Autonomous Self-Healing Agent)
    heal_parser = subparsers.add_parser(
        "heal",
        help="Autonomous self-healing: extract secrets to .env, update .gitignore, and rewrite AST",
    )
    heal_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory to heal (default: .)",
    )
    heal_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview proposed AST changes and diffs without modifying files",
    )
    heal_parser.add_argument(
        "--env-file",
        type=str,
        default=".env",
        help="Target environment file to store secrets (default: .env)",
    )
    heal_parser.add_argument(
        "--repo",
        "-r",
        type=str,
        default=".",
        help="Repository root directory (default: .)",
    )
    heal_parser.add_argument(
        "--config",
        "-c",
        type=str,
        default=None,
        help="Path to .aegisgate.yml config file",
    )

    return parser


def run_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.threshold is not None:
        config.entropy_threshold = args.threshold
    if args.mode:
        config.mode = args.mode

    target = args.target

    # Read content
    if target == "-":
        content = sys.stdin.read()
        file_path = "stdin"
    else:
        path = Path(target)
        if not path.exists():
            print(f"Error: Target path '{target}' does not exist.", file=sys.stderr)
            return 2
        if path.is_dir():
            return run_directory_scan(path, config, args.format)
        content = path.read_text(encoding="utf-8", errors="replace")
        file_path = str(path)

    fmt_type = "python" if file_path.endswith(".py") else "auto"
    engine = RedactionEngine(config)

    try:
        res = engine.redact_text(content, format_type=fmt_type)
    except IntegrityCorruptionError as e:
        print(f"🚨 [AegisGate Block] {e}", file=sys.stderr)
        return 1

    if args.format == "json":
        summary = {
            "target": file_path,
            "secrets_detected": len(res.findings),
            "mode": config.mode,
            "findings": [
                {
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "confidence": f.confidence,
                    "line": f.line_number,
                    "entropy": f.entropy,
                    "token_masked": f.token[:4] + "****" if len(f.token) > 4 else "****",
                }
                for f in res.findings
            ],
            "redacted_content": res.redacted_text if config.mode == "mask" else None,
        }
        print(json.dumps(summary, indent=2))
    else:
        if res.findings:
            print(f"\n🔍 [AegisGate Scan] {file_path}: {len(res.findings)} secret(s) found!")
            for idx, f in enumerate(res.findings, start=1):
                loc = f":{f.line_number}" if f.line_number else ""
                print(f"  [{idx}] {f.rule_name} ({f.category}, {f.confidence} confidence){loc}")
                print(f"      Entropy: {f.entropy:.2f} | Context: {f.context.strip()[:60]}")
            print()
        else:
            print(f"✅ [AegisGate Scan] {file_path}: Clean. No secrets detected.")

    if args.in_place and target != "-" and config.mode == "mask" and res.secrets_redacted > 0:
        Path(target).write_text(res.redacted_text, encoding="utf-8")
        print(f"💾 In-place redaction saved to {target}")

    if config.mode == "block" and len(res.findings) > 0:
        return 1

    return 0


def run_directory_scan(dir_path: Path, config: AegisConfig, output_format: str) -> int:
    """Scans all text and python files in a directory."""
    total_findings = 0
    engine = RedactionEngine(config)
    results = []

    for p in dir_path.rglob("*"):
        if p.is_file() and not any(part.startswith(".") for part in p.parts):
            if p.suffix in (".py", ".json", ".yml", ".yaml", ".env", ".txt", ".md", ".sh"):
                try:
                    content = p.read_text(encoding="utf-8", errors="replace")
                    fmt = "python" if p.suffix == ".py" else "auto"
                    res = engine.redact_text(content, format_type=fmt)
                    if res.findings:
                        total_findings += len(res.findings)
                        results.append((str(p), res.findings))
                except Exception:
                    pass

    if output_format == "json":
        data = {
            "directory": str(dir_path),
            "total_secrets": total_findings,
            "files_with_secrets": [
                {
                    "file": f,
                    "findings_count": len(f_list),
                    "rules": [x.rule_name for x in f_list],
                }
                for f, f_list in results
            ],
        }
        print(json.dumps(data, indent=2))
    else:
        print(f"\n📂 [AegisGate Directory Scan] {dir_path}")
        print(f"   Total files flagged: {len(results)} | Total secrets: {total_findings}")
        for f, f_list in results:
            print(f"   • {f}: {len(f_list)} secret(s)")
            for x in f_list:
                print(f"       - {x.rule_name} (entropy: {x.entropy:.2f})")
        print()

    return 1 if (config.mode == "block" and total_findings > 0) else 0


def run_serve(args: argparse.Namespace) -> int:
    import uvicorn
    from aegisgate.intercept.proxy import create_proxy_app

    config = load_config(args.config)
    if args.upstream:
        config.proxy_upstream_url = args.upstream
    if args.mode:
        config.mode = args.mode
    host = args.host or config.proxy_host
    port = args.port or config.proxy_port

    print("=" * 78)
    print("🛡️  AEGISGATE SECURITY PROXY SERVER")
    print("=" * 78)
    print(f"📍 Local Proxy Address   : http://{host}:{port}")
    print(f"🌐 Upstream Provider URL : {config.proxy_upstream_url}")
    print(f"⚙️  Security Policy Mode  : {config.mode.upper()}")
    print(f"🔢 Entropy Threshold     : {config.entropy_threshold} bits/char")
    print("=" * 78)

    app = create_proxy_app(config)
    uvicorn.run(app, host=host, port=port)
    return 0


def run_init_hook(args: argparse.Namespace) -> int:
    success = PrecommitFirewall.install_hook(repo_dir=args.repo)
    return 0 if success else 1


def run_check_diff(args: argparse.Namespace) -> int:
    firewall = PrecommitFirewall(repo_dir=args.repo)
    return firewall.run_check()


def run_heal(args: argparse.Namespace) -> int:
    from aegisgate.agent import AutonomousRemediator, RemediationPlan

    config = load_config(args.config)
    remediator = AutonomousRemediator(config)
    target = Path(args.target).resolve()
    repo_root = Path(args.repo).resolve() if args.repo else (target if target.is_dir() else target.parent)

    print("=" * 78)
    print("🤖 AEGISGATE AUTONOMOUS HEALING AGENT")
    print("=" * 78)

    if target.is_file():
        orig_code = target.read_text(encoding="utf-8", errors="replace")
        try:
            rem_code, actions, env_entries = remediator.plan_code(orig_code, file_label=str(target))
        except Exception as e:
            print(f"🚨 [AegisGate Error] Failed to plan remediation: {e}", file=sys.stderr)
            return 1

        if not actions:
            print(f"✅ [AegisGate] No credentials detected in {target}. Nothing to heal.")
            return 0

        diff = remediator.planner.generate_diff(str(target), orig_code, rem_code)
        plan = RemediationPlan(
            target_files=[str(target)],
            actions=actions,
            env_entries=env_entries,
            gitignore_needs_update=remediator.planner.check_gitignore_status(repo_root),
            unified_diffs={str(target): diff},
            total_secrets=len(actions),
        )
    else:
        plan = remediator.plan_workspace(target)

    if not plan.actions:
        print(f"✅ [AegisGate] All files in {target} are clean. Zero secrets to heal.")
        return 0

    print(f"Found {plan.total_secrets} credential(s) across {len(plan.target_files)} file(s).\n")
    for act in plan.actions:
        print(f"  • {act.file_path}:{act.line_number} -> Extract to {act.env_var_name}")
        print(f"    Code replacement: {act.remediated_snippet}")

    if args.dry_run:
        print("\n--- Dry Run: Proposed Unified Diffs ---")
        for f, diff_text in plan.unified_diffs.items():
            print(f"\n{diff_text}")
        print("\n[Dry Run] No files modified on disk.")
        return 0

    result = remediator.apply_plan(plan, repo_root=repo_root, env_file_name=args.env_file)
    if result.success:
        print("\n" + "=" * 78)
        print("✅ Autonomous Remediation Applied Successfully!")
        print(f"   • Files Rewritten: {len(result.files_remediated)}")
        print(f"   • Secrets Extracted to {args.env_file}: {len(result.env_vars_extracted)}")
        if result.gitignore_updated:
            print(f"   • Updated .gitignore with {args.env_file}")
        print("=" * 78)
        return 0
    else:
        print(f"🚨 Remediation failed: {result.error_message}", file=sys.stderr)
        return 1


def main():
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        code = run_scan(args)
        sys.exit(code)
    elif args.command == "serve":
        code = run_serve(args)
        sys.exit(code)
    elif args.command == "init-hook":
        code = run_init_hook(args)
        sys.exit(code)
    elif args.command == "check-diff":
        code = run_check_diff(args)
        sys.exit(code)
    elif args.command == "heal":
        code = run_heal(args)
        sys.exit(code)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
