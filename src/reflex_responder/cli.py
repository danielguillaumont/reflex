"""Command-line entry point.

Exit codes:
    0  success
    1  error (bad input, unreadable file, out-of-scope credential)
    2  usage error (from Click)
    3  refused: a secret was passed on the command line
    4  not built yet: the command arrives in a later milestone
    5  sense raised alerts, or Heal found something still open
    6  a containment action failed, or a guard refused it for good
    7  heal verify: the old credential still works
"""

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer

from reflex_responder import __version__
from reflex_responder.case import LEDGER_FILE, new_case_id, resolve_case_dir
from reflex_responder.doctor import (
    Check,
    Status,
    aws_checks,
    entra_checks,
    github_checks,
    jwt_claims,
    worst,
)
from reflex_responder.explain import (
    Fixture,
    NotBuilt,
    Settings,
    azure_tokens,
    build_provider,
    github_token,
    make_ctx,
    open_ledger,
    parse_since,
    run_explain,
)
from reflex_responder.gate import GROUND_TRUTH_FILE, load_truth, score
from reflex_responder.intake import (
    CredentialKind,
    CredentialRef,
    Intake,
    IntakeError,
    read_aws_key_id,
    read_credential,
    read_file,
    read_limited,
    redact,
    redaction,
    secret_in_argv,
)
from reflex_responder.ledger import Ledger
from reflex_responder.models import Case
from reflex_responder.providers.base import Provider
from reflex_responder.report import verdict, write_case
from reflex_responder.sanitize import UnsafeFixture, sanitize_folder
from reflex_responder.sense.alerts import Alert
from reflex_responder.sense.alerts import group as group_alerts
from reflex_responder.sense.alerts import save as save_alerts
from reflex_responder.sense.baseline import Baseline
from reflex_responder.sense.inputs import HoneyList, InputError, load_leaks
from reflex_responder.sense.logs import LogFormatError
from reflex_responder.sense.run import SenseRun, detect, save_signals, short
from reflex_responder.sense.run import run as sense_run
from reflex_responder.shadow.policy import Policy, split_suppressed
from reflex_responder.shadow.policy import load as load_policy
from reflex_responder.sources.aws import RESPONDER_ROLE, AwsSource
from reflex_responder.sources.base import ResponseStore
from reflex_responder.sources.http import HttpSource
from reflex_responder.timeline import Responders

EXIT_ERROR = 1
EXIT_REFUSED = 3
NOT_BUILT = 4
EXIT_SIGNALS = 5
EXIT_ACTION = 6
EXIT_ALIVE = 7
EXIT_OUTBREAK_OPEN = 9  # v5.0: an outbreak with a credential not yet proven dead

ARGV_REFUSAL = (
    "Refused: that looks like a secret on the command line. It is now in your shell history, "
    "so treat it as leaked as well. Pass secrets with --stdin or --from-file instead."
)

app = typer.Typer(
    name="reflex",
    help=(
        "Reflex: contain in seconds, explain in minutes. "
        "An open-source responder for leaked and stolen cloud credentials."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def run() -> None:
    """Console entry point. Checks the raw command line before Click parses it."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    if secret_in_argv(sys.argv[1:]):
        typer.echo(ARGV_REFUSAL, err=True)
        raise SystemExit(EXIT_REFUSED)
    app()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"reflex {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Reflex: contain in seconds, explain in minutes."""


def _not_built(milestone: str) -> NoReturn:
    typer.echo(f"Not built yet: arrives in {milestone}. See BUILD_PLAN.md.", err=True)
    raise typer.Exit(code=NOT_BUILT)


def _fail(message: str) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(code=EXIT_ERROR)


def read_input(
    *,
    stdin: bool,
    from_file: Path | None,
    aws_key_id: str | None,
    app_id: str | None,
    keep_aws_secret: bool = False,
) -> Intake:
    chosen = sum([stdin, from_file is not None, aws_key_id is not None])
    if chosen != 1:
        raise typer.BadParameter("Give exactly one of --stdin, --from-file or --aws-key-id.")
    try:
        if aws_key_id is not None:
            return read_aws_key_id(aws_key_id)
        text = read_file(from_file) if from_file is not None else read_limited(sys.stdin)
        return read_credential(text, app_id=app_id, keep_aws_secret=keep_aws_secret)
    except IntakeError as exc:
        _fail(str(exc))


def _parse_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise typer.BadParameter("Use an ISO time such as 2026-12-11T10:02:00Z.") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _provider(ref: CredentialRef, settings: Settings, **kwargs: Any) -> Provider:
    try:
        return build_provider(ref, settings, **kwargs)
    except NotBuilt as exc:
        _not_built(str(exc))
    except (ValueError, RuntimeError) as exc:
        raise typer.BadParameter(str(exc)) from None


def _finish(case: Case, out: Path, ledger: Ledger) -> None:
    folder = write_case(case, out, ledger=ledger)
    typer.echo("")
    for line in verdict(case):
        typer.echo(line)
    typer.echo(f"Report: {folder / 'report.html'}")


@app.command()
def explain(
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the credential from standard input.")
    ] = False,
    from_file: Annotated[
        Path | None,
        typer.Option("--from-file", help="Read the credential from a file.", dir_okay=False),
    ] = None,
    aws_key_id: Annotated[
        str | None,
        typer.Option("--aws-key-id", help="An AWS access key ID. The secret isn't needed."),
    ] = None,
    app_id: Annotated[
        str | None,
        typer.Option("--app-id", help="Entra application (client) ID, if known."),
    ] = None,
    leaked_at: Annotated[
        str | None,
        typer.Option("--leaked-at", help="When the credential leaked (ISO time, UTC)."),
    ] = None,
    since: Annotated[str, typer.Option("--since", help="How far back to look.")] = "90d",
    out: Annotated[Path, typer.Option("--out", help="Where case folders go.")] = Path("cases"),
    aws_profile: Annotated[
        str | None, typer.Option("--aws-profile", help="AWS profile for the responder.")
    ] = None,
    aws_role_name: Annotated[
        str, typer.Option("--aws-role-name", help="Responder role in member accounts.")
    ] = RESPONDER_ROLE,
    entra_tenant: Annotated[
        str | None, typer.Option("--entra-tenant", help="Entra tenant ID to investigate in.")
    ] = None,
    workspace: Annotated[
        str | None,
        typer.Option("--workspace", help="Log Analytics workspace ID with Entra sign-in logs."),
    ] = None,
    github_org: Annotated[
        str | None, typer.Option("--github-org", help="GitHub organization to search.")
    ] = None,
    probe: Annotated[
        bool,
        typer.Option(
            "--probe",
            help="GitHub: call GET /user with the leaked token to learn its owner and scopes.",
        ),
    ] = False,
    record: Annotated[
        Path | None,
        typer.Option("--record", help="Also save raw responses here as a replay fixture."),
    ] = None,
) -> None:
    """Explain one credential: whose it is, what it can reach, what it did, what it created."""
    intake = read_input(stdin=stdin, from_file=from_file, aws_key_id=aws_key_id, app_id=app_id)
    ref = intake.ref
    typer.echo(f"Credential: {ref.label} {ref.display} ({ref.fingerprint})")
    from reflex_responder.intake import PLAYBOOK_KINDS

    if ref.kind in PLAYBOOK_KINDS:
        from reflex_responder import ai_keys

        data = ai_keys.report(ref, now=datetime.now(UTC), leaked_at=_parse_time(leaked_at))
        md, _ = ai_keys.write(data, out / ai_keys.folder_name(ref))
        typer.echo(str(data["why"]))
        typer.echo(f"Playbook: {md}")
        raise typer.Exit(EXIT_SIGNALS)  # use is Unknown
    if not ref.in_scope:
        _fail(f"{ref.label} isn't supported in v0.1.")
    try:
        window = parse_since(since)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    leaked = _parse_time(leaked_at)
    case_id = new_case_id()
    ledger = open_ledger(out, case_id)
    store = ResponseStore() if record else None
    settings = Settings(
        aws_profile=aws_profile,
        aws_role_name=aws_role_name,
        entra_tenant=entra_tenant,
        workspace_id=workspace,
        github_org=github_org,
        probe=probe,
    )
    if ref.kind is CredentialKind.ENTRA_CLIENT_SECRET and not entra_tenant:
        raise typer.BadParameter("Entra secrets need --entra-tenant.")
    provider = _provider(
        ref, settings, case_id=case_id, ledger=ledger, record=store, secret=intake.secret
    )
    ctx = make_ctx(case_id, now=None, since=window, leaked_at=leaked)
    secrets_ = [intake.secret] if intake.secret else []
    with redaction(secrets_):
        try:
            case = run_explain(ref, provider, ctx, mode="live")
        except Exception as exc:
            _fail(redact(f"{type(exc).__name__}: {exc}", secrets_))
    if store is not None and record is not None:
        store.save(record)
        typer.echo(f"Recorded {len(store.calls)} responses to {record}")
    _finish(case, out, ledger)


@app.command()
def replay(
    fixture: Annotated[
        Path, typer.Argument(help="Fixture folder with meta.json and responses.json")
    ],
    out: Annotated[Path, typer.Option("--out", help="Where case folders go.")] = Path("cases"),
) -> None:
    """Run a full explanation offline from a recorded fixture."""
    try:
        fx = Fixture.load(fixture)
    except FileNotFoundError as exc:
        _fail(f"Not a fixture folder: {exc.filename}")
    ref = fx.ref()
    ctx = fx.ctx()
    ledger = open_ledger(out, ctx.case_id)
    provider = _provider(ref, fx.settings(), case_id=ctx.case_id, ledger=ledger, replay=fx.store)
    typer.echo(f"Replaying {fixture} ({ref.label} {ref.display})")
    case = run_explain(ref, provider, ctx, mode="replay", synthetic=fx.synthetic)
    _finish(case, out, ledger)
    truth_file = fixture / GROUND_TRUTH_FILE
    if truth_file.exists():
        result = score(case, load_truth(truth_file))
        typer.echo("")
        typer.echo("Release gate against ground truth:")
        for name, value, status in result.rows():
            typer.echo(f"  {name:<24} {value:<14} {status}")
        for a in result.missing_actions:
            typer.echo(f"  missing: {a['time']} {a['action']} ({a['credential']})")
        for c in result.missing_children:
            typer.echo(f"  missing child: {c['kind']} {c['id']}")
        if not result.passed:
            raise typer.Exit(EXIT_ERROR)


@app.command()
def sanitize(
    fixture: Annotated[Path, typer.Argument(help="A recorded fixture folder to sanitize in place")],
) -> None:
    """Replace account IDs and IP addresses in a recorded fixture before committing it."""
    try:
        s = sanitize_folder(fixture)
    except UnsafeFixture as exc:
        _fail(f"{exc} Don't commit this fixture.")
    typer.echo(f"Sanitized {fixture}: {len(s.accounts)} account(s), {len(s.ips)} address(es).")


@app.command()
def doctor(
    provider: Annotated[
        list[str] | None,
        typer.Option("--provider", help="aws, entra or github. Repeat for several."),
    ] = None,
    aws_profile: Annotated[
        str | None, typer.Option("--aws-profile", help="AWS profile for the responder.")
    ] = None,
    entra_tenant: Annotated[
        str | None, typer.Option("--entra-tenant", help="Entra tenant ID.")
    ] = None,
    github_org: Annotated[
        str | None, typer.Option("--github-org", help="GitHub organization.")
    ] = None,
    strict: Annotated[
        bool, typer.Option("--strict", help="Exit 1 on warnings too, for CI.")
    ] = False,
) -> None:
    """Show what Reflex can see, and whether it holds any write access, before you need it."""
    chosen = [p.lower() for p in provider] if provider else ["aws"]
    if not provider:
        chosen += ["entra"] if entra_tenant else []
        chosen += ["github"] if github_org else []
    unknown = set(chosen) - {"aws", "entra", "github"}
    if unknown:
        raise typer.BadParameter(f"Unknown provider: {', '.join(sorted(unknown))}")
    checks: list[Check] = []
    for name in chosen:
        try:
            checks += _doctor_one(name, aws_profile, entra_tenant, github_org)
        except Exception as exc:
            checks.append(Check(name, "connect", Status.FAIL, f"{type(exc).__name__}: {exc}"))
    for c in checks:
        finding = f" [{c.finding}]" if c.finding else ""
        typer.echo(f"  {c.status.value:<4}  {c.provider:<6}  {c.name:<24} {c.detail}{finding}")
    overall = worst(checks)
    typer.echo(f"\nOverall: {overall.value}")
    if overall is Status.FAIL or (strict and overall is Status.WARN):
        raise typer.Exit(EXIT_ERROR)


def _doctor_one(
    name: str, aws_profile: str | None, entra_tenant: str | None, github_org: str | None
) -> list[Check]:
    case_id = "doctor"
    if name == "aws":
        return aws_checks(AwsSource(case_id=case_id, profile=aws_profile))
    if name == "entra":
        if not entra_tenant:
            raise typer.BadParameter("--provider entra needs --entra-tenant.")
        tokens = azure_tokens(entra_tenant)
        claims = jwt_claims(tokens("graph.microsoft.com"))
        oid = str(claims["oid"]) if claims.get("idtyp") == "app" and claims.get("oid") else None
        src = HttpSource("entra", case_id, account=entra_tenant, token=tokens)
        return entra_checks(src, self_object_id=oid)
    if not github_org:
        raise typer.BadParameter("--provider github needs --github-org.")
    token = github_token()
    src = HttpSource("github", case_id, account=github_org, token=lambda _host: token)
    return github_checks(src, github_org)


def _load_rules(path: Path) -> Policy:
    try:
        return load_policy(path)
    except ValueError as exc:
        _fail(str(exc))


def _with_children(decisions: list[Any], rules: Any, result: Any) -> list[Any]:
    """Lineage (v2.0): with ``follow_children``, add decisions for what each credential Reflex
    would act on made during the incident."""
    if not rules.follow_children:
        return decisions
    from reflex_responder.shadow.lineage import follow

    made = [m for f in result.files for m in f.made]
    return decisions + follow(decisions, made, rules, result.baseline)


# v3.0: networks and agents first seen this lately are learned but not trusted (baseline.py).
DEFAULT_MATURITY = "3d"


def _agent_inputs(
    agents: Path | None, members: Path | None
) -> tuple[dict[str, Any] | None, set[str] | None]:
    """v7.0: the agent inventory and the org's members, for RFX-S-017."""
    if agents is None and members is None:
        return None, None
    from reflex_responder.agents import inventory as ai
    from reflex_responder.agents.scope import read_members

    try:
        return (
            ai.read(agents) if agents else None,
            read_members(members) if members else None,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _fail(f"--agents or --members: {exc}")


def _person_links(users: Path | None) -> dict[str, str] | None:
    """v8.0: GitHub login to the person's sign-in name, from users.json."""
    if users is None:
        return None
    from reflex_responder.sessions.scope import read_people

    try:
        people = read_people(users)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _fail(f"--users: {exc}")
    return {p.github.lower(): p.name for p in people.people if p.github}


def _sense_core(
    paths: list[Path],
    *,
    out: Path,
    window: str,
    since: str | None,
    baseline: Path | None,
    honey: Path | None,
    leaks: list[Path] | None,
    rules: Policy | None,
    policy_name: str | None,
    responder: list[str] | None = None,
    trail_buckets: list[str] | None = None,
    maturity: str = DEFAULT_MATURITY,
    agents: Path | None = None,
    members: Path | None = None,
    users: Path | None = None,
    oidc: Path | None = None,
) -> tuple[SenseRun, list[Alert], list[Alert]]:
    """Run Sense as ``reflex sense`` does and save its files. Returns the run, the alerts, and
    alerts built from the signals the policy suppressed."""
    try:
        span = parse_since(window)
        young = None if maturity in ("0", "off") else parse_since(maturity)
    except ValueError as exc:
        _fail(str(exc))
    start = _parse_time(since)
    try:
        saved = Baseline.load(baseline) if baseline else None
        decoys = HoneyList.load(honey) if honey else None
        found = load_leaks(leaks) if leaks else None
        own = Responders.of(responder or [])
        held, people = _agent_inputs(agents, members)
        links = _person_links(users)
        from reflex_responder.trust.oidc import load as load_oidc

        trust_cfg = load_oidc(oidc) if oidc else None
        result = sense_run(
            paths,
            window=span,
            since=start,
            baseline=saved,
            own=own,
            trail_buckets=trail_buckets or [],
            maturity=young,
        )
    except (LogFormatError, InputError, ValueError) as exc:
        _fail(str(exc))
    for f in result.files:
        typer.echo(f"Read {f.path.name}: {f.format}, {len(f.events)} events, {f.skipped} skipped")
    typer.echo(f"Learning from before {result.since.isoformat()}; examining from then on.")
    for q in result.quiet:
        typer.echo(f"Gap: {q.text}")
    if result.runs and (held is None or people is None):
        typer.echo(
            "Gap: workflow runs were given without --agents and --members, so RFX-S-017 "
            "(an agent started by an outsider) can't be checked."
        )
    if result.people.signins:
        typer.echo(
            f"Read {len(result.people.signins)} people's sign-in(s) for RFX-S-019 and RFX-S-020."
        )
    if result.people.tokens and links is None:
        typer.echo(
            "Gap: GitHub OAuth tokens were read without --users, so a new token after a risky "
            "sign-in (RFX-S-020) can't be joined to its person."
        )
    if result.exchanges:
        typer.echo(f"Read {len(result.exchanges)} web identity exchange(s) for RFX-S-021 and 022.")
        if trust_cfg is None or not trust_cfg.has_ranges:
            typer.echo(
                "Gap: no runner networks or GitHub Actions ranges (--oidc), so a token exchanged "
                "off its runner (RFX-S-022) can't be told."
            )
    rows = result.summary()
    if not rows:
        typer.echo("No credential activity in the window.")
    for r in rows:
        new = []
        if r.new_networks:
            new.append(f"{len(r.new_networks)} new network(s)")
        if r.new_agents:
            new.append(f"{len(r.new_agents)} new user agent(s)")
        typer.echo(
            f"  {short(r.credential):<24} {r.principal or '-':<40} "
            f"{r.in_window:>5} events, {r.learned:>5} learned"
            + (f"  [{', '.join(new)}]" if new else "")
        )
    if result.responder:
        typer.echo(f"Set aside {len(result.responder)} of Reflex's own calls.")
    if found is not None:
        typer.echo(
            f"Leak reports: {len(found.leaks)} finding(s) Sense can match"
            + (
                f", {found.unmatchable} it can't (no log field to match)"
                if found.unmatchable
                else ""
            )
        )
    ranges = rules.known_networks() if rules else None
    signals, quiet = split_suppressed(
        detect(
            result,
            honey=decoys,
            leaks=found,
            ranges=ranges,
            own=own,
            agents=held,
            members=people,
            links=links,
            oidc=trust_cfg,
        ),
        rules,
    )
    if quiet:
        typer.echo(f"{len(quiet)} signal(s) suppressed by {policy_name or 'policy'}.")
    raised = group_alerts(signals)
    path = result.baseline.save(out)
    save_signals(signals, out)
    jsonl, md = save_alerts(raised, out)
    typer.echo(f"Baseline: {path}")
    typer.echo(f"Alerts: {md} and {jsonl.name}")
    return result, raised, group_alerts(quiet)


@app.command()
def sense(
    paths: Annotated[
        list[Path],
        typer.Argument(
            help="Exported log files: CloudTrail (.json/.json.gz), lookup-events output, Entra "
            "sign-ins, GitHub audit log, or a Reflex timeline.jsonl",
            exists=True,
            dir_okay=False,
        ),
    ],
    out: Annotated[Path, typer.Option("--out", help="Where baseline.json goes.")] = Path("sense"),
    window: Annotated[
        str,
        typer.Option(help="Examine this much time before the newest event; learn from the rest."),
    ] = "24h",
    since: Annotated[
        str | None, typer.Option(help="Start of the window as an ISO time, instead of --window.")
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(help="A saved baseline.json to learn from as well.", exists=True),
    ] = None,
    honey: Annotated[
        Path | None,
        typer.Option(help="honey.yaml: decoy credentials that must never be used.", exists=True),
    ] = None,
    leaks: Annotated[
        list[Path] | None,
        typer.Option(
            help="A leak report: gitleaks or TruffleHog JSON, GitHub secret scanning alerts, or "
            "AWS Health events. Raw secrets in it stay in memory.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option(
            help="A Reflex policy file: its networks count as known, its suppressions apply.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format", help="reflex, or ocsf to also write alerts as OCSF Detection Findings."
        ),
    ] = "reflex",
    responder: Annotated[
        list[str] | None,
        typer.Option(
            "--responder",
            help="One of Reflex's own identities (an ARN, GitHub login or Entra app ID), beside "
            "the ReflexReadOnly and ReflexContain roles. Repeat for more. Calls with Reflex's "
            "user agent from anyone else raise RFX-S-009.",
        ),
    ] = None,
    maturity: Annotated[
        str,
        typer.Option(
            help="Baseline maturity: a network or user agent first seen this lately, with a "
            "tool the credential never used before, isn't trusted yet. 0 turns it off.",
        ),
    ] = DEFAULT_MATURITY,
    trail_bucket: Annotated[
        list[str] | None,
        typer.Option(
            "--trail-bucket",
            help="A bucket your CloudTrail trails write to. Changes to its policy or lifecycle "
            "raise RFX-S-010. Buckets named in CreateTrail or UpdateTrail records count too.",
        ),
    ] = None,
    agents: Annotated[
        Path | None,
        typer.Option(
            help="v7.0: the folder reflex agents inventory wrote. With --members and workflow "
            "runs among the logs, an agent started by an outsider raises RFX-S-017.",
            exists=True,
        ),
    ] = None,
    members: Annotated[
        Path | None,
        typer.Option(help="v7.0: gh api orgs/ORG/members --paginate, as JSON.", exists=True),
    ] = None,
    users: Annotated[
        Path | None,
        typer.Option(
            help="v8.0: users.json (each person's Entra, GitHub and AWS IDs), so a GitHub token "
            "after a risky sign-in raises RFX-S-020.",
            exists=True,
        ),
    ] = None,
    oidc: Annotated[
        Path | None,
        typer.Option(
            help="v9.0: oidc.yaml (your GitHub owners, runner networks and GitHub's Actions "
            "ranges), for RFX-S-021 and RFX-S-022.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Read exported logs, learn what each credential normally does, and flag what isn't.

    Exits 5 when a detector fired."""
    if fmt not in ("reflex", "ocsf"):
        raise typer.BadParameter("--format: reflex or ocsf.")
    rules = _load_rules(policy) if policy else None
    _, raised, _ = _sense_core(
        paths,
        out=out,
        window=window,
        since=since,
        baseline=baseline,
        honey=honey,
        leaks=leaks,
        rules=rules,
        policy_name=policy.name if policy else None,
        responder=responder,
        trail_buckets=trail_bucket,
        maturity=maturity,
        agents=agents,
        members=members,
        users=users,
        oidc=oidc,
    )
    if fmt == "ocsf":
        from reflex_responder.sense import interop

        now = datetime.now(UTC)
        findings = out / "alerts.ocsf.jsonl"
        with findings.open("w", encoding="utf-8", newline="\n") as fh:
            for a in raised:
                fh.write(json.dumps(interop.ocsf(a, now=now)) + "\n")
        typer.echo(f"OCSF: {findings} ({len(raised)} Detection Finding(s))")
    if not raised:
        typer.echo("No alerts.")
        return
    typer.echo("")
    for a in raised:
        who = f" ({a.principal})" if a.principal else ""
        typer.echo(f"[{a.severity}] {a.id} {short(a.credential)}{who}: {', '.join(a.detectors)}")
        for reason in a.reasons:
            typer.echo(f"    {reason}")
        typer.echo(f"    Next: {a.next}")
    raise typer.Exit(EXIT_SIGNALS)


@app.command()
def shadow(
    paths: Annotated[
        list[Path],
        typer.Argument(
            help="Exported log files, as for `reflex sense`.", exists=True, dir_okay=False
        ),
    ],
    policy: Annotated[
        Path | None,
        typer.Option(
            help="A Reflex policy file. Leave out to use Reflex's default pack.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    out: Annotated[
        Path, typer.Option("--out", help="Where decisions and Sense's files go.")
    ] = Path("shadow"),
    window: Annotated[
        str,
        typer.Option(help="Examine this much time before the newest event; learn from the rest."),
    ] = "24h",
    since: Annotated[
        str | None, typer.Option(help="Start of the window as an ISO time, instead of --window.")
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(help="A saved baseline.json to learn from as well.", exists=True),
    ] = None,
    honey: Annotated[
        Path | None,
        typer.Option(help="honey.yaml: decoy credentials that must never be used.", exists=True),
    ] = None,
    leaks: Annotated[
        list[Path] | None,
        typer.Option(
            help="A leak report: gitleaks or TruffleHog JSON, GitHub secret scanning alerts, or "
            "AWS Health events. Raw secrets in it stay in memory.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    agents: Annotated[
        Path | None,
        typer.Option(
            help="v7.0: the folder reflex agents inventory wrote (for RFX-S-017).", exists=True
        ),
    ] = None,
    members: Annotated[
        Path | None,
        typer.Option(help="v7.0: gh api orgs/ORG/members --paginate, as JSON.", exists=True),
    ] = None,
    users: Annotated[
        Path | None,
        typer.Option(
            help="v8.0: users.json (each person's Entra, GitHub and AWS IDs), so a GitHub token "
            "after a risky sign-in raises RFX-S-020.",
            exists=True,
        ),
    ] = None,
    oidc: Annotated[
        Path | None,
        typer.Option(
            help="v9.0: oidc.yaml (your GitHub owners, runner networks and GitHub's Actions "
            "ranges), for RFX-S-021 and RFX-S-022.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Run Sense, apply a policy, and write what Reflex WOULD have done. Nothing is done.

    Writes decisions.jsonl and shadow.md next to Sense's files. Exits 0: shadow measures, it
    doesn't alert."""
    from reflex_responder.shadow.engine import counts, decide
    from reflex_responder.shadow.engine import save as save_decisions
    from reflex_responder.shadow.policy import default_path

    target = policy or default_path()
    rules = _load_rules(target)
    result, raised, quiet = _sense_core(
        paths,
        out=out,
        window=window,
        since=since,
        baseline=baseline,
        honey=honey,
        leaks=leaks,
        rules=rules,
        policy_name=target.name,
        agents=agents,
        members=members,
        users=users,
        oidc=oidc,
    )
    decisions = _with_children(
        decide(raised, rules, result.baseline, suppressed=quiet), rules, result
    )
    jsonl, md = save_decisions(decisions, out, policy_name=target.name)
    typer.echo(f"Decisions: {md} and {jsonl.name}")
    typer.echo("Shadow mode: nothing was done.")
    n = counts(decisions)
    typer.echo(
        f"{len(decisions)} decision(s): " + ", ".join(f"{v} {k}" for k, v in n.items() if v)
        if decisions
        else "No decisions: no alert matched a policy."
    )
    for d in decisions:
        typer.echo(
            f"  [{d.outcome}] {d.action} on {short(d.credential)} at "
            f"{d.fires_at.strftime('%Y-%m-%d %H:%M:%S')} UTC ({d.policy})"
        )
        if d.guard:
            typer.echo(f"      {d.guard}")


@app.command()
def verify(
    case: Annotated[
        str,
        typer.Argument(help="Case folder, a case ID under ./cases, or a React state folder"),
    ],
    expect: Annotated[
        str | None,
        typer.Option(
            help="A head hash written down earlier, outside the folder. Fails unless the chain "
            "still contains it, which catches a ledger rewritten from the start."
        ),
    ] = None,
) -> None:
    """Check a hash-chained ledger. Write down the head it prints somewhere else (a ticket, a
    chat message), and check against it later with --expect."""
    from reflex_responder.ledger import verify as verify_ledger

    try:
        folder = resolve_case_dir(case)
    except FileNotFoundError:
        _fail(f"No case folder found for {case!r}.")
    path = folder / LEDGER_FILE
    if not path.exists():
        _fail(f"{path} doesn't exist.")
    result = verify_ledger(path, expect)
    if result.ok:
        typer.echo(f"OK: {result.count} entries, head {result.head}")
        return
    where = f" at line {result.first_bad_line}" if result.first_bad_line else ""
    typer.echo(f"BROKEN{where}: {result.reason}", err=True)
    raise typer.Exit(code=EXIT_ERROR)


@app.command()
def mcp(
    folder: Annotated[
        Path,
        typer.Argument(
            help="A folder of Reflex output: Sense or React files, case folders, a debt page.",
            exists=True,
            file_okay=False,
        ),
    ],
) -> None:
    """Serve FOLDER to an AI assistant over stdio, read-only (MCP). It can read alerts, cases
    and debt; it can't run a provider call, write a file or reach containment. Log text is
    returned marked untrusted."""
    from reflex_responder.mcp import serve

    serve(folder)


@app.command()
def console(
    folder: Annotated[
        Path,
        typer.Argument(
            help="A folder of Reflex output: Sense, Shadow or React files, a race, cases, debt.",
            exists=True,
        ),
    ],
    port: Annotated[int, typer.Option(help="Port on 127.0.0.1; 0 picks a free one.")] = 0,
    policy: Annotated[
        Path | None,
        typer.Option(help="The policy file, to show its caps on the Queue view.", exists=True),
    ] = None,
    export: Annotated[
        Path | None,
        typer.Option(help="Write the console as one self-contained HTML file and exit."),
    ] = None,
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the page in the default browser.")
    ] = True,
) -> None:
    """Arc: see FOLDER as one incident, in the browser (v4.0). Read-only and local: it serves
    on 127.0.0.1 with a per-run token, answers only GET, and changes nothing. Every action it
    shows is a command for you to run."""
    from reflex_responder.console.server import Console, serve
    from reflex_responder.console.server import export as export_page

    if export is not None:
        export.write_text(export_page(folder, policy), encoding="utf-8", newline="\n")
        typer.echo(f"Wrote {export}. It opens offline and makes no request.")
        return
    if not 0 <= port <= 65535:
        raise typer.BadParameter("--port: 0 to 65535.")
    here = Console(folder, policy)

    def ready(url: str) -> None:
        typer.echo(f"Arc is on {url}")
        typer.echo("Read-only, on this machine only. The link carries a token: don't share it.")
        typer.echo("Ctrl-C to stop.")
        if open_browser:
            import webbrowser

            webbrowser.open(url)

    try:
        serve(here, port, ready)
    except KeyboardInterrupt:
        typer.echo("Stopped.")


logs_app = typer.Typer(help="Exported logs themselves (v3.0).", no_args_is_help=True)
app.add_typer(logs_app, name="logs")


@logs_app.command("verify")
def logs_verify(
    folder: Annotated[
        Path,
        typer.Argument(
            help="An export of a trail's bucket: AWSLogs/... with its CloudTrail-Digest files.",
            exists=True,
            file_okay=False,
        ),
    ],
) -> None:
    """Check CloudTrail log files against their digest files: altered or missing files and a
    broken digest chain show up. Reads files only. Exits 5 when anything doesn't check out."""
    from reflex_responder.sense.integrity import verify as verify_logs

    result = verify_logs(folder)
    for line in result.lines():
        typer.echo(line)
    if result.digests == 0:
        typer.echo("No digest files found: nothing could be verified (a gap, not a pass).")
        raise typer.Exit(code=EXIT_SIGNALS)
    if not result.clean:
        raise typer.Exit(code=EXIT_SIGNALS)
    typer.echo("OK: every log file matches its digest, and the digest chain is whole.")


corpus_app = typer.Typer(
    help="Synthetic organisations for measuring Sense (v0.3). Everything in them is fake.",
    no_args_is_help=True,
)
app.add_typer(corpus_app, name="corpus")


@corpus_app.command("generate")
def corpus_generate(
    seed: Annotated[int, typer.Option(help="Random seed. The same seed gives the same bytes.")],
    out: Annotated[Path, typer.Option(help="Folder to write the corpus into.")],
    days: Annotated[int, typer.Option(help="Days of activity, at least 14.")] = 30,
) -> None:
    """Write a month of fake activity for dozens of credentials, with labelled attacks."""
    from reflex_responder.corpus.generate import generate

    try:
        meta = generate(seed, out, days=days)
    except ValueError as exc:
        _fail(str(exc))
    typer.echo(
        f"Seed {seed}: {meta['events']:,} events, {meta['credentials']} credentials, "
        f"{meta['attacks']} attacks over {days} days in {out}"
    )


@corpus_app.command("score")
def corpus_score(
    folders: Annotated[
        list[Path],
        typer.Argument(
            help="Corpus folders from `reflex corpus generate`.", exists=True, file_okay=False
        ),
    ],
    out: Annotated[
        Path | None, typer.Option(help="Write the full table and every false positive here.")
    ] = None,
    learn_days: Annotated[int, typer.Option(help="Days learned before the first scored day.")] = 7,
    policy: Annotated[
        Path | None,
        typer.Option(
            help="Score with this policy's networks and suppressions.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Replay each corpus one day at a time and count right and wrong alerts."""
    from reflex_responder.corpus.score import Score, markdown, rate, score

    try:
        rules = load_policy(policy) if policy else None
    except ValueError as exc:
        _fail(str(exc))
    total = Score()
    for folder in folders:
        try:
            total = total.merge(
                score(
                    folder,
                    learn_days=learn_days,
                    policy=rules,
                    policy_name=policy.name if policy else None,
                )
            )
        except (FileNotFoundError, KeyError, ValueError) as exc:
            _fail(f"{folder} isn't a corpus folder: {exc}")
    fp = len(total.false_positives)
    main = [a for a in total.attacks if not a.label.variant]
    variants = [a for a in total.attacks if a.label.variant]
    typer.echo(
        f"{len(total.seeds)} corpus(es), {total.benign_days:,} benign credential-days: "
        f"{fp} false positive(s), {rate(fp, total.benign_days)} per 100 credential-days."
    )
    typer.echo(
        f"v0.2-style attacks with every expected detector: "
        f"{sum(a.as_expected for a in main)}/{len(main)}; new variants caught: "
        f"{sum(a.detected for a in variants)}/{len(variants)}."
    )
    if total.policy is not None:
        acted = sum(1 for a in main if a.contained_at)
        typer.echo(
            f"Shadow ({total.policy}): {len(total.wrong_containments)} wrong containment(s) on "
            f"benign credentials; {acted}/{len(main)} v0.2-style attacks reach would_act. "
            "Nothing was done."
        )
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown(total), encoding="utf-8", newline="\n")
        typer.echo(f"Table: {out}")


policy_app = typer.Typer(help="Reflex policy files (v0.3: shadow mode only).", no_args_is_help=True)
app.add_typer(policy_app, name="policy")


@policy_app.command("check")
def policy_check(
    path: Annotated[
        Path | None,
        typer.Argument(
            help="The policy file. Leave out to check Reflex's default pack.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Validate a policy file and explain every problem by line and key."""
    from reflex_responder.shadow.policy import default_path

    target = path or default_path()
    try:
        p = load_policy(target)
    except ValueError as exc:
        _fail(str(exc))
    cidrs = sum(len(n.cidrs) for n in p.networks)
    window = int(p.ratify_window.total_seconds() // 60)
    never = len(p.never.principals) + len(p.never.credentials)
    typer.echo(
        f"OK: {target.name}: {len(p.policies)} policies, {len(p.networks)} known network(s) "
        f"({cidrs} CIDR), {never} never-list entries, {len(p.suppress)} suppression(s)."
    )
    typer.echo(
        f"Mode {p.mode}; ratify window {window} min; caps {p.caps.per_hour} per hour, "
        f"{p.caps.per_day} per day."
    )
    for s in p.suppress:
        typer.echo(f"  Suppression of {s.detector} expires {s.until.isoformat()}: {s.reason}")
    if p.acts and p.scope is not None:
        from reflex_responder.catalogs import containment_actions

        places = {
            "aws": ", ".join(p.scope.aws_accounts) or "nowhere",
            "entra": ", ".join(p.scope.entra_tenants) or "nowhere",
        }
        typer.echo("This policy carries out, after the ratify window and with --execute:")
        for rule in p.policies:
            action = containment_actions()[rule.do]
            if action.tier == 1:
                where = places.get(action.provider, "nowhere")
                typer.echo(f"  {rule.name}: {rule.do} in {action.provider} {where}")
            else:
                typer.echo(f"  {rule.name}: {rule.do} is Tier 2, so a human is asked instead")


# -- v0.4 React ---------------------------------------------------------------------------------

DEFAULT_STATE = Path(".reflex")
StateOpt = Annotated[Path, typer.Option("--state", help="The react state folder.")]
ExecuteOpt = Annotated[
    bool, typer.Option("--execute", help="Make the change. Without it, every run is a dry run.")
]
AwsProfileOpt = Annotated[
    str | None,
    typer.Option(help="AWS profile that may assume ReflexContain in the target accounts."),
]


def _usage(message: str) -> NoReturn:
    raise typer.BadParameter(message)


def _state(folder: Path) -> Any:
    from reflex_responder.react.state import State

    try:
        return State(folder)
    except ValueError as exc:
        _fail(str(exc))


def _show(a: Any) -> str:
    return f"{a.id} {a.action} on {a.target.describe()}"


@app.command()
def react(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Exported log files, as for `reflex sense`.", exists=True, dir_okay=False
        ),
    ] = None,
    policy: Annotated[
        Path,
        typer.Option(help="A Reflex policy file with mode: react.", exists=True, dir_okay=False),
    ] = Path("reflex.yaml"),
    state: StateOpt = DEFAULT_STATE,
    apply_due: Annotated[
        bool, typer.Option("--apply-due", help="Carry out every due action that passes the guards.")
    ] = False,
    execute: ExecuteOpt = False,
    aws_profile: AwsProfileOpt = None,
    entra_tenant: Annotated[
        str | None, typer.Option(help="The Entra tenant the logs came from, for Entra actions.")
    ] = None,
    out: Annotated[Path, typer.Option("--out", help="Where Sense's files go.")] = Path("react"),
    window: Annotated[
        str,
        typer.Option(help="Examine this much time before the newest event; learn from the rest."),
    ] = "24h",
    since: Annotated[
        str | None, typer.Option(help="Start of the window as an ISO time, instead of --window.")
    ] = None,
    baseline: Annotated[
        Path | None, typer.Option(help="A saved baseline.json to learn from as well.", exists=True)
    ] = None,
    honey: Annotated[
        Path | None,
        typer.Option(help="honey.yaml: decoy credentials that must never be used.", exists=True),
    ] = None,
    leaks: Annotated[
        list[Path] | None,
        typer.Option(
            help="A leak report: gitleaks or TruffleHog JSON, GitHub secret scanning alerts, or "
            "AWS Health events. Raw secrets in it stay in memory.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    agents: Annotated[
        Path | None,
        typer.Option(
            help="v7.0: the folder reflex agents inventory wrote (for RFX-S-017).", exists=True
        ),
    ] = None,
    members: Annotated[
        Path | None,
        typer.Option(help="v7.0: gh api orgs/ORG/members --paginate, as JSON.", exists=True),
    ] = None,
    users: Annotated[
        Path | None,
        typer.Option(
            help="v8.0: users.json (each person's Entra, GitHub and AWS IDs), so a GitHub token "
            "after a risky sign-in raises RFX-S-020.",
            exists=True,
        ),
    ] = None,
    oidc: Annotated[
        Path | None,
        typer.Option(
            help="v9.0: oidc.yaml (your GitHub owners, runner networks and GitHub's Actions "
            "ranges), for RFX-S-021 and RFX-S-022.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Run Sense and the policy on LOGS and queue each would_act decision; with --apply-due,
    carry out what is due. Nothing changes anywhere without --execute.

    Each action is due once the ratify window has passed, on the clock. `reflex veto` stops it;
    `reflex approve` makes it due now. Run `reflex react --apply-due --execute` on a schedule."""
    from reflex_responder.react.executors import available
    from reflex_responder.react.queue import apply_due as run_due
    from reflex_responder.react.queue import enqueue
    from reflex_responder.shadow.engine import decide

    if not paths and not apply_due:
        _usage("give log files to queue actions from, --apply-due, or both")
    rules = _load_rules(policy)
    if not rules.acts:
        _fail(f"{policy.name} is in {rules.mode} mode; use `reflex shadow`, or set mode: react")
    st = _state(state)
    _queue_outbreak(st, rules, entra_tenant)
    if paths:
        result, raised, quiet = _sense_core(
            paths,
            out=out,
            window=window,
            since=since,
            baseline=baseline,
            honey=honey,
            leaks=leaks,
            rules=rules,
            policy_name=policy.name,
            agents=agents,
            members=members,
            users=users,
            oidc=oidc,
        )
        decisions = _with_children(
            decide(raised, rules, result.baseline, suppressed=quiet), rules, result
        )
        added = enqueue(decisions, rules, st, now=datetime.now(UTC), entra_tenant=entra_tenant)
        st.save()
        typer.echo(f"Queued {len(added)} new action(s) in {state}.")
        for a in added:
            why = f"  [unresolved: {a.unresolved}]" if a.unresolved else ""
            typer.echo(f"  {_show(a)}, due {a.due_at.strftime('%Y-%m-%d %H:%M:%S')} UTC{why}")
        from reflex_responder.catalogs import containment_actions
        from reflex_responder.react.state import Ask

        now = datetime.now(UTC)
        for d in decisions:
            if d.outcome == "would_ask":
                command = containment_actions()[d.action].command(d.credential, d.principal)
                ask = Ask(
                    id="RFX-K-" + d.id.removeprefix("RFX-D-"),
                    decision=d.id,
                    alert=d.alert,
                    policy=d.policy,
                    action=d.action,
                    credential=d.credential,
                    principal=d.principal,
                    parent=d.parent,
                    command=command,
                    asked_at=now,
                )
                st.ask(ask, now)
                typer.echo(
                    f"  Needs a human: {d.action} on {short(d.credential)} ({d.policy}); "
                    f"when done: reflex done {ask.id}"
                )
                if command:
                    typer.echo(f"    {command}")
        st.save()
    if not apply_due:
        typer.echo("Nothing was carried out.")
        return
    ex = available(st, aws_profile=aws_profile)
    results = run_due(rules, st, ex, execute=execute, now=datetime.now(UTC))
    st.save()
    if not results:
        typer.echo("Nothing is due.")
    bad = False
    for a, what in results:
        typer.echo(f"{_show(a)}: [{a.status}] {what}")
        held = a.status == "pending" and not what.startswith("dry run")
        bad = bad or held or a.status in ("refused", "failed")
    if bad:
        raise typer.Exit(EXIT_ACTION)


@app.command()
def actions(
    state: StateOpt = DEFAULT_STATE,
    ledger: Annotated[bool, typer.Option("--ledger", help="Also show the ledger.")] = False,
    stop: Annotated[bool, typer.Option("--stop", help="Turn the kill switch on.")] = False,
    resume: Annotated[bool, typer.Option("--resume", help="Turn the kill switch off.")] = False,
) -> None:
    """List every queued action and its status. --stop and --resume work the kill switch."""
    from reflex_responder.ledger import verify
    from reflex_responder.react.state import LEDGER_FILE, STOP_FILE

    if stop and resume:
        _usage("--stop and --resume can't be used together")
    if stop:
        state.mkdir(parents=True, exist_ok=True)
        (state / STOP_FILE).write_text(f"stopped {datetime.now(UTC).isoformat()}\n", "utf-8")
        typer.echo(f"Kill switch on: {state / STOP_FILE}. Nothing will be carried out.")
    if resume:
        (state / STOP_FILE).unlink(missing_ok=True)
        typer.echo("Kill switch off.")
    st = _state(state)
    halted = st.stopped()
    if halted:
        typer.echo(f"Kill switch: {halted}.")
    if not st.actions:
        typer.echo(f"No actions in {state}.")
    for a in sorted(st.actions.values(), key=lambda x: (x.queued_at, x.id)):
        typer.echo(f"{_show(a)} [{a.status}] (due {a.due_at.strftime('%Y-%m-%d %H:%M:%S')} UTC)")
        if a.notes:
            last = a.notes[-1]
            typer.echo(f"    last: {last.event}{': ' + last.note if last.note else ''}")
    if ledger and (state / LEDGER_FILE).exists():
        check = verify(state / LEDGER_FILE)
        typer.echo(f"Ledger: {check.count} entries, chain {'intact' if check.ok else 'BROKEN'}.")
        for line in (state / LEDGER_FILE).read_text("utf-8").splitlines():
            typer.echo(f"  {line}")


def _one(verb: str, ident: str, state: Path, reason: str) -> None:
    from reflex_responder.react import queue

    st = _state(state)
    try:
        getattr(queue, verb)(st, ident, now=datetime.now(UTC), reason=reason)
    except (KeyError, ValueError) as exc:
        _fail(str(exc).strip("'\""))
    st.save()


IdArg = Annotated[str, typer.Argument(help="The action ID (RFX-X-…).")]
ReasonOpt = Annotated[str, typer.Option(help="Why, for the record.")]


@app.command()
def veto(ident: IdArg, reason: ReasonOpt, state: StateOpt = DEFAULT_STATE) -> None:
    """Cancel a pending action. It will never be carried out."""
    _one("veto", ident, state, reason)
    typer.echo(f"Vetoed {ident}.")


@app.command()
def done(
    ident: Annotated[str, typer.Argument(help="The ask ID (RFX-K-…).")],
    reason: ReasonOpt,
    state: StateOpt = DEFAULT_STATE,
) -> None:
    """Mark a Tier 2 ask done: a human took the step. It leaves the debt page, and the ledger
    records who said so and why."""
    st = _state(state)
    try:
        st.done(ident, datetime.now(UTC), reason)
    except (KeyError, ValueError) as exc:
        _fail(str(exc).strip("'\""))
    st.save()
    typer.echo(f"Marked {ident} done.")


@app.command()
def approve(ident: IdArg, reason: ReasonOpt, state: StateOpt = DEFAULT_STATE) -> None:
    """Make a pending action due now, skipping the rest of the ratify window."""
    _one("approve", ident, state, reason)
    typer.echo(f"Approved {ident}: due now. Run `reflex react --apply-due --execute`.")


@app.command()
def undo(
    ident: IdArg,
    state: StateOpt = DEFAULT_STATE,
    execute: ExecuteOpt = False,
    aws_profile: AwsProfileOpt = None,
) -> None:
    """Restore what an applied action changed, and check that it took. The kill switch doesn't
    block undo: undo only restores."""
    from reflex_responder.react.executors import available
    from reflex_responder.react.queue import undo as run_undo

    st = _state(state)
    try:
        what = run_undo(
            st,
            ident,
            available(st, aws_profile=aws_profile),
            execute=execute,
            now=datetime.now(UTC),
        )
    except (KeyError, ValueError) as exc:
        _fail(str(exc).strip("'\""))
    st.save()
    typer.echo(f"{ident}: {what}")
    if what.startswith("undo failed"):
        raise typer.Exit(EXIT_ACTION)


# -- v0.5 Heal ----------------------------------------------------------------------------------

heal_app = typer.Typer(
    help="Heal: rotation playbooks and proof the old credential is dead (v0.5).",
    no_args_is_help=True,
)
app.add_typer(heal_app, name="heal")


def _heal_folder(out: Path, fingerprint: str) -> Path:
    return out / fingerprint.replace(":", "-")


def _credential_id(ref: CredentialRef, key_id: str | None) -> str:
    """What the logs call the credential."""
    if ref.kind is CredentialKind.AWS_ACCESS_KEY and ref.key_id:
        return ref.key_id
    if ref.kind is CredentialKind.ENTRA_CLIENT_SECRET:
        if not key_id:
            raise typer.BadParameter(
                "Entra secrets need --key-id: the secret's keyId, as the sign-in logs name it."
            )
        return key_id
    if ref.hashed_token:
        return ref.hashed_token
    _fail(f"{ref.label} isn't supported by heal.")


@heal_app.command("plan")
def heal_plan(
    logs: Annotated[
        list[Path], typer.Argument(help="Exported logs from before the incident.", exists=True)
    ],
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the old credential from stdin.")
    ] = False,
    from_file: Annotated[
        Path | None, typer.Option(help="Read the old credential from a file.", exists=True)
    ] = None,
    aws_key_id: Annotated[str | None, typer.Option(help="The old AWS key ID.")] = None,
    app_id: Annotated[str | None, typer.Option(help="The Entra app's application ID.")] = None,
    key_id: Annotated[str | None, typer.Option(help="The Entra secret's keyId.")] = None,
    until: Annotated[
        str | None,
        typer.Option(help="Where the baseline ends: the incident's start (ISO time)."),
    ] = None,
    started: Annotated[
        str | None, typer.Option(help="When rotation started (ISO time). Default: now.")
    ] = None,
    policy: Annotated[
        Path | None, typer.Option(help="A policy file whose networks name addresses.", exists=True)
    ] = None,
    out: Annotated[Path, typer.Option(help="Where heal results go.")] = Path("heal"),
) -> None:
    """Write the rotation playbook: consumers from the logs, then ordered steps with the
    command a human runs and the read-only check that shows each is done."""
    from reflex_responder.heal import consumers as cons
    from reflex_responder.heal import playbook
    from reflex_responder.sense.logs import load_all

    ref = read_input(stdin=stdin, from_file=from_file, aws_key_id=aws_key_id, app_id=app_id).ref
    cred = _credential_id(ref, key_id)
    cut = _parse_time(until)
    events = [e for f in load_all(logs) for e in f.events]
    networks = _load_rules(policy).known_networks() if policy else None
    if cut is None:
        typer.echo(
            "Warning: no --until, so the incident itself is in the baseline. An attacker's use "
            "would be listed as a consumer.",
            err=True,
        )
    found = cons.find(events, cred, until=cut, networks=networks)
    plan = playbook.build(
        ref, cred, principal=cons.principal_of(events, cred), consumers=found,
        started_at=_parse_time(started) or datetime.now(UTC), baseline_until=cut,
        app_id=app_id,
    )  # fmt: skip
    folder = _heal_folder(out, ref.fingerprint)
    path = playbook.save(plan, folder)
    Ledger(folder / "ledger.jsonl").append(
        "heal:plan", service="heal", params={"credential": ref.fingerprint},
        response={"consumers": [c.id for c in found], "steps": [s.id for s in plan.steps]},
        mode="plan", now=plan.started_at,
    )  # fmt: skip
    typer.echo(f"{ref.label} {ref.display}: {len(found)} consumer(s), {len(plan.steps)} steps")
    for c, m in zip(found, plan.migrations, strict=True):
        typer.echo(f"  {c.label} ({c.grade.value}, {c.events} events): {m.migration.value}")
    typer.echo(f"Playbook: {path}")


def _status_inventory(
    plan: Any, *, aws_profile: str | None, entra_tenant: str | None, ledger: Ledger, now: datetime
) -> Any:
    """Read the provider's inventory for a playbook, read-only. None when it can't be read."""
    from reflex_responder.heal import inventory as inv

    case_id = f"heal-{plan.fingerprint[7:15]}"
    if plan.kind == CredentialKind.AWS_ACCESS_KEY.value:
        hub = AwsSource(case_id=case_id, ledger=ledger, profile=aws_profile)
        user = (
            plan.principal.rsplit("/", 1)[-1]
            if plan.principal and ":user/" in plan.principal
            else None
        )
        return inv.aws(hub, plan.credential_id, user)
    if plan.kind == CredentialKind.ENTRA_CLIENT_SECRET.value and entra_tenant and plan.app_id:
        graph = HttpSource(
            "entra", case_id, ledger=ledger, account=entra_tenant,
            token=azure_tokens(entra_tenant),
        )  # fmt: skip
        return inv.entra(graph, plan.app_id, now, key_id=plan.credential_id)
    return None


@heal_app.command("status")
def heal_status(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(help="Exported logs from since rotation started.", exists=True),
    ] = None,
    out: Annotated[Path, typer.Option(help="The heal folder.")] = Path("heal"),
    state: Annotated[
        Path | None, typer.Option(help="v0.4's state folder, to link containment actions.")
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="Don't read the provider's inventory.")
    ] = False,
    aws_profile: Annotated[str | None, typer.Option(help="AWS profile for Reflex itself.")] = None,
    entra_tenant: Annotated[str | None, typer.Option(help="Entra tenant ID.")] = None,
) -> None:
    """Re-check every open step of every playbook, read-only. Exit 0 when all are done, 5 when
    steps remain, 7 when an old credential was proven ALIVE."""
    from reflex_responder.heal import playbook
    from reflex_responder.heal.prove import ProveDead, Verdict
    from reflex_responder.heal.verify import RESULT_FILE
    from reflex_responder.react.state import State
    from reflex_responder.sense.logs import load_all

    folders = sorted(p.parent for p in out.glob(f"*/{playbook.HEAL_FILE}"))
    if not folders:
        _fail(f"No playbooks under {out}. Run reflex heal plan first.")
    now = datetime.now(UTC)
    events = [e for f in load_all(logs) for e in f.events] if logs else None
    actions = list(State(state).actions.values()) if state else None
    remaining = 0
    alive = False
    for folder in folders:
        plan = playbook.load(folder)
        ledger = Ledger(folder / "ledger.jsonl")
        proven_path = folder / RESULT_FILE
        proven = (
            ProveDead.model_validate_json(proven_path.read_text("utf-8"))
            if proven_path.exists()
            else None
        )
        alive = alive or (proven is not None and proven.verdict is Verdict.ALIVE)
        found = None
        if not offline:
            found = _status_inventory(
                plan, aws_profile=aws_profile, entra_tenant=entra_tenant, ledger=ledger, now=now
            )
        applied = (
            [a.id for a in actions if a.credential == plan.credential_id and a.status == "applied"]
            if actions is not None
            else None
        )
        seen = playbook.Observations(
            now=now, inventory=found, events=events, react_applied=applied, proven=proven
        )
        playbook.check(plan, seen, ledger)
        playbook.save(plan, folder)
        left = plan.open_steps
        remaining += len(left)
        done = len(plan.steps) - len(left)
        typer.echo(f"{plan.credential} ({plan.kind}): {done} of {len(plan.steps)} steps done")
        for s in left:
            typer.echo(f"  open: {s.title}" + (f" ({s.evidence})" if s.evidence else ""))
    if alive:
        typer.echo("An old credential still works: see prove-dead.json.")
        raise typer.Exit(EXIT_ALIVE)
    if remaining:
        raise typer.Exit(EXIT_SIGNALS)


@heal_app.command("verify")
def heal_verify(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(help="Exported logs to check for use after the cut-over.", exists=True),
    ] = None,
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the old credential from stdin.")
    ] = False,
    from_file: Annotated[
        Path | None, typer.Option(help="Read the old credential from a file.", exists=True)
    ] = None,
    aws_key_id: Annotated[
        str | None, typer.Option(help="An AWS key ID, when you don't have the secret.")
    ] = None,
    probe: Annotated[
        bool,
        typer.Option(
            "--probe", help="Retest the old secret against the provider. Recorded in the ledger."
        ),
    ] = False,
    cutover: Annotated[
        str | None,
        typer.Option(help="When the old credential was removed (ISO time), for the log check."),
    ] = None,
    user: Annotated[str | None, typer.Option(help="The AWS key's IAM user, if known.")] = None,
    aws_profile: Annotated[str | None, typer.Option(help="AWS profile for Reflex itself.")] = None,
    entra_tenant: Annotated[str | None, typer.Option(help="Entra tenant ID.")] = None,
    app_id: Annotated[str | None, typer.Option(help="The Entra app's application ID.")] = None,
    key_id: Annotated[str | None, typer.Option(help="The Entra secret's keyId, if known.")] = None,
    out: Annotated[Path, typer.Option(help="Where heal results go.")] = Path("heal"),
) -> None:
    """Prove the old credential dead: retest it (--probe), read the provider's inventory, and
    check the logs. Exit 0 dead, 5 not proven, 7 still works."""
    from reflex_responder.heal import inventory as inv
    from reflex_responder.heal import retest as rt
    from reflex_responder.heal.prove import Verdict, log_use
    from reflex_responder.heal.verify import prove_dead, save
    from reflex_responder.sense.logs import load_all

    intake = read_input(
        stdin=stdin, from_file=from_file, aws_key_id=aws_key_id, app_id=app_id,
        keep_aws_secret=probe,
    )  # fmt: skip
    ref, secret = intake.ref, intake.secret
    now = datetime.now(UTC)
    when = _parse_time(cutover)
    folder = _heal_folder(out, ref.fingerprint)
    ledger = Ledger(folder / "ledger.jsonl")
    case_id = f"heal-{ref.fingerprint[7:15]}"
    with redaction([secret] if secret else []):
        result_retest = None
        if ref.kind is CredentialKind.AWS_ACCESS_KEY:
            hub = AwsSource(case_id=case_id, ledger=ledger, profile=aws_profile)
            found = inv.aws(hub, str(ref.key_id), user)
            if probe and secret is not None:
                result_retest = rt.aws(str(ref.key_id), secret, case_id)
            credential_id = str(ref.key_id)
        elif ref.kind is CredentialKind.ENTRA_CLIENT_SECRET:
            if not (entra_tenant and app_id):
                raise typer.BadParameter("Entra secrets need --entra-tenant and --app-id.")
            graph = HttpSource(
                "entra", case_id, ledger=ledger, account=entra_tenant,
                token=azure_tokens(entra_tenant),
            )  # fmt: skip
            found = inv.entra(graph, app_id, now, key_id=key_id, hint=ref.hint)
            if probe and secret is not None:
                result_retest = rt.entra(entra_tenant, app_id, secret, case_id)
            credential_id = key_id or app_id
        elif ref.kind.value.startswith("github_"):
            found = inv.github(ref.kind.value)
            if probe and secret is not None:
                result_retest = rt.github(secret, case_id)
            credential_id = str(ref.hashed_token)
        else:
            _fail(f"{ref.label} isn't supported by heal verify.")
        events = [e for f in load_all(logs) for e in f.events] if logs else None
        used = log_use(events, credential_id, when) if events is not None else None
        result = prove_dead(
            ref, retest=result_retest, inventory=found, logs=used, cutover=when, now=now,
            ledger=ledger, credential_id=credential_id,
        )  # fmt: skip
    path = save(result, folder)
    typer.echo(f"{ref.label} {ref.display}: {result.verdict.value.upper()}")
    for reason in result.reasons:
        typer.echo(f"  {reason}")
    if probe and secret is None:
        typer.echo("  --probe needs the secret itself (from --stdin or --from-file).")
    typer.echo(f"Result: {path}")
    if result.verdict is Verdict.ALIVE:
        raise typer.Exit(EXIT_ALIVE)
    if result.verdict is not Verdict.DEAD:
        raise typer.Exit(EXIT_SIGNALS)


@app.command("debt")
def debt_cmd(
    state: Annotated[Path | None, typer.Option(help="v0.4's state folder.")] = Path(".reflex"),
    cases: Annotated[Path | None, typer.Option(help="v0.1 case folders.")] = Path("cases"),
    heal: Annotated[Path | None, typer.Option(help="Heal's folder.")] = Path("heal"),
    max_age: Annotated[
        str, typer.Option(help="The organisation's maximum secret age, such as 90d.")
    ] = "90d",
    out: Annotated[Path, typer.Option(help="Where debt.md and debt.html go.")] = Path(),
) -> None:
    """Revocation debt: everything left open, oldest first, from files only. Run reflex heal
    status first for fresh inventory. Exit 0 nothing open, 5 debt remains, 7 an old credential
    still works."""
    from reflex_responder.heal import debt as dbt

    try:
        age = parse_since(max_age)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    found = dbt.gather(now=datetime.now(UTC), state=state, cases=cases, heal=heal, max_age=age)
    md, page = dbt.write(found, out)
    typer.echo(f"{len(found.items)} open item(s).")
    for item in found.items[:10]:
        typer.echo(f"  {item.opened_at.date().isoformat()}  {dbt.TITLES[item.kind]}: "
                   f"{item.credential} {item.title}")  # fmt: skip
    if len(found.items) > 10:
        typer.echo(f"  ... and {len(found.items) - 10} more")
    for gap in found.gaps:
        typer.echo(f"  not read: {gap}")
    typer.echo(f"Debt: {md} and {page}")
    if found.alive:
        raise typer.Exit(EXIT_ALIVE)
    if found.items:
        raise typer.Exit(EXIT_SIGNALS)


export_app = typer.Typer(help="Reflex's detections for other tools (v2.0).", no_args_is_help=True)
app.add_typer(export_app, name="export")


@export_app.command("sigma")
def export_sigma(
    out: Annotated[Path, typer.Option(help="Where the .yml rules go.")] = Path("sigma"),
    honey: Annotated[
        Path | None,
        typer.Option(help="honey.yaml: also write a rule for the AWS decoy keys.", exists=True),
    ] = None,
) -> None:
    """Sigma rules for the detections a single log record shows, and the ones it can't."""
    from reflex_responder.sense import interop

    rules = interop.sigma_rules(HoneyList.load(honey) if honey else None)
    out.mkdir(parents=True, exist_ok=True)
    for name, rule in rules.items():
        (out / name).write_text(interop.sigma_yaml(rule), encoding="utf-8", newline="\n")
        typer.echo(f"  {name}: {rule['title']}")
    typer.echo(f"{len(rules)} Sigma rule(s) in {out}.")
    typer.echo("Not expressible as one-record rules (they need history, rates or joins):")
    for detector, why in interop.CANT.items():
        typer.echo(f"  {detector}: {why}")


@app.command("shrink")
def shrink_cmd(
    paths: Annotated[
        list[Path],
        typer.Argument(
            help="Exported CloudTrail logs: what each identity used.", exists=True, dir_okay=False
        ),
    ],
    case: Annotated[
        Path | None,
        typer.Option(
            help="A Reach case folder: also list what it found granted and unused.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    principal: Annotated[
        str | None, typer.Option(help="Only this identity (an IAM user or role ARN).")
    ] = None,
    out: Annotated[Path, typer.Option(help="Where shrink.md and shrink.json go.")] = Path("shrink"),
) -> None:
    """Least privilege from logs (v2.0): for each AWS identity, what it used and the IAM policy
    allowing exactly that. Read-only: Reflex prints the policies and a human applies them."""
    from reflex_responder import shrink
    from reflex_responder.models import Grant
    from reflex_responder.sense.logs import load_all
    from reflex_responder.sense.run import dedupe
    from reflex_responder.timeline import is_responder

    events = dedupe(e for f in load_all(paths) for e in f.events)
    for e in events:
        e.responder = is_responder(e)
    found = shrink.usage(events)
    if principal is not None:
        found = {k: v for k, v in found.items() if k == principal}
    grants: dict[str, list[Grant]] | None = None
    if case is not None:
        c = Case.model_validate_json((case / "case.json").read_text("utf-8"))
        ident = c.identity
        # Reach records an IAM user by name and account; Shrink keys identities by ARN.
        who = (
            f"arn:aws:iam::{ident.account}:user/{ident.principal_name}"
            if ident and ident.provider == "aws" and ident.principal_type == "IAM user"
            else None
        )
        if who is None:
            typer.echo("The case isn't for an IAM user: granted and unused isn't listed.")
        grants = {who: c.grants} if who else {}
    out.mkdir(parents=True, exist_ok=True)
    md = out / "shrink.md"
    md.write_text(shrink.markdown(found, grants) + "\n", encoding="utf-8", newline="\n")
    data = {
        who: {
            "calls": u.calls,
            "days": len(u.days),
            "actions": dict(sorted(u.actions.items())),
            "policy": u.policy(),
            **(
                {"granted_unused": [g.permission for g in shrink.unused_grants(u, grants[who])]}
                if grants and who in grants
                else {}
            ),
        }
        for who, u in found.items()
    }
    js = out / "shrink.json"
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    for who, u in found.items():
        typer.echo(f"{who}: {len(u.actions)} actions across {len(u.services())} services")
    if not found:
        typer.echo("No AWS identity made a successful call in these logs.")
    typer.echo(f"Shrink: {md} and {js}. Nothing was changed.")


# -- v1.0 The Race ----------------------------------------------------------------------------

race_app = typer.Typer(
    help="The Race: an emulated agentic attacker against Reflex, in a simulation (v1.0).",
    no_args_is_help=True,
)
app.add_typer(race_app, name="race")


def _race_duration(value: str, what: str) -> timedelta:
    """'30s', '5m', '6h' or '1d'."""
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    if len(value) < 2 or value[-1] not in units or not value[:-1].isdigit():
        raise typer.BadParameter(f"{what}: use a number and a unit, such as 30s, 5m or 6h.")
    return timedelta(**{units[value[-1]]: int(value[:-1])})


@race_app.command("run")
def race_run(
    attacker: Annotated[str, typer.Option(help="The attacker's plan.")] = "minimal",
    speed: Annotated[str, typer.Option(help="agentic or human.")] = "agentic",
    contender: Annotated[
        str,
        typer.Option(
            help="unopposed, shadow, react-15m, react-5m, react-oncall, react-principal, "
            "react-v2 or react-v2-shrunk."
        ),
    ] = "react-15m",
    seed: Annotated[int, typer.Option(help="The same seed gives the same race.")] = 7,
    log_delay: Annotated[
        str, typer.Option(help="Mean delay for every log source (CloudTrail's is about 5m).")
    ] = "5m",
    propagation: Annotated[
        str, typer.Option(help="How long containment takes to take effect (an assumption).")
    ] = "30s",
    poll: Annotated[str, typer.Option(help="How often Reflex reads new logs.")] = "1m",
    oncall: Annotated[
        str, typer.Option(help="react-oncall: how long a person takes to answer an alert.")
    ] = "30m",
    duration: Annotated[str, typer.Option(help="How long the race lasts after the leak.")] = "6h",
    route: Annotated[
        str, typer.Option(help="private (stolen, never reported) or public (pushed, reported).")
    ] = "private",
    report: Annotated[
        str, typer.Option(help="public: from the push to the provider's report (an assumption).")
    ] = "10s",
    first_use: Annotated[
        str, typer.Option(help="public: from the push to the attacker's first call.")
    ] = "2m",
    out: Annotated[Path, typer.Option(help="Where race.json goes.")] = Path("race"),
) -> None:
    """Run one race. Nothing leaves this machine: the attacker, the cloud and the logs are all
    simulated, and Reflex runs its real pipeline on them. Writes race.json and race.html, a
    replay of the race on one clock."""
    from reflex_responder.race import delivery
    from reflex_responder.race.engine import RACE_FILE, Settings
    from reflex_responder.race.engine import run as run_race

    mean = _race_duration(log_delay, "--log-delay")
    settings = Settings(
        seed=seed,
        attacker=attacker,
        speed=speed,
        contender=contender,
        cloudtrail=delivery.scaled(mean, delivery.CLOUDTRAIL.source),
        entra=delivery.scaled(mean, delivery.ENTRA.source),
        github=delivery.scaled(mean, delivery.GITHUB.source),
        propagation=_race_duration(propagation, "--propagation"),
        poll=_race_duration(poll, "--poll"),
        oncall=_race_duration(oncall, "--oncall"),
        duration=_race_duration(duration, "--duration"),
        route=route,
        expose_after=_race_duration(report, "--report"),
        first_use=_race_duration(first_use, "--first-use"),
    )
    try:
        result = run_race(settings, out)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    o = result["outcome"]

    def ago(seconds: int | None) -> str:
        return "never" if seconds is None else f"{seconds // 60}m{seconds % 60:02d}s"

    typer.echo(f"Race: {attacker} ({speed}) against {contender}, seed {seed}. Simulated.")
    reached = o["stage_reached"] or "nothing"
    typer.echo(f"  attacker: {o['steps_ok']} of {o['steps_tried']} calls worked, reached "
               f"{reached}; objective at {ago(o['seconds_to_objective'])}")  # fmt: skip
    typer.echo(f"  reflex:   alert at {ago(o['seconds_to_alert'])}, contained at "
               f"{ago(o['seconds_to_contain'])}, dark at {ago(o['seconds_to_dark'])}")  # fmt: skip
    typer.echo(f"  winner:   {o['winner']}")
    for reason in o["reasons"]:
        typer.echo(f"    {reason}")
    typer.echo(f"Race: {out / RACE_FILE} and {out / 'race.html'}")


def _seed_range(value: str) -> list[int]:
    """'111-120' or '7' or '7,9'."""
    out: list[int] = []
    try:
        for part in value.split(","):
            lo, _, hi = part.partition("-")
            out += list(range(int(lo), int(hi or lo) + 1))
    except ValueError:
        raise typer.BadParameter("--seeds: use 111-120, 7 or 7,9.") from None
    return out


@race_app.command("bench")
def race_bench(
    seeds: Annotated[str, typer.Option(help="Seeds for the matrix, such as 111-120.")] = "111-120",
    sweep_seeds: Annotated[
        str, typer.Option(help="Seeds for the delay and propagation sweep.")
    ] = "111-115",
    fixtures: Annotated[
        Path | None,
        typer.Option(help="A folder of benign log fixtures to replay through the race loop."),
    ] = None,
    out: Annotated[Path, typer.Option(help="Where results.md and results.json go.")] = Path(
        "race-bench"
    ),
    release: Annotated[
        str,
        typer.Option(
            help="1.0 (v1.0's contenders), 2.0 (v2.0's, both leak routes), 3.0 (the contested "
            "race: six adversaries against react-v2 and react-v3), 5.0 (the outbreak race), "
            "6.0 (the vendor race), 7.0 (the agent race), 8.0 (the session race) or 9.0 "
            "(the trust race)."
        ),
    ] = "1.0",
) -> None:
    """Run every attacker at both speeds against every contender, sweep the assumed delays, and
    measure the benign cost. Simulated: nothing leaves this machine."""
    from reflex_responder.race import bench as rb
    from reflex_responder.race import bench2

    if release not in ("1.0", "2.0", "3.0", "5.0", "6.0", "7.0", "8.0", "9.0"):
        raise typer.BadParameter("--release: 1.0, 2.0, 3.0, 5.0, 6.0, 7.0, 8.0 or 9.0.")
    paths = sorted(fixtures.glob("*.json")) if fixtures else None
    if release == "9.0":
        from reflex_responder.race import trust as rtrust

        b9 = rtrust.bench(_seed_range(seeds))
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b9), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(rtrust.markdown(b9), encoding="utf-8", newline="\n")
        g9 = b9["gate"]
        typer.echo(
            f"{len(b9['races'])} trust races. react-v9: {g9['react-v9']['mints_after_revoke']} "
            f"mints after a revoke, {g9['react-v9']['footholds_left']} footholds left; revoke: "
            f"{g9['revoke']['mints_after_revoke']} mints after a revoke, "
            f"{g9['revoke']['footholds_left']} left."
        )
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "8.0":
        from reflex_responder.race import sessions as rsess

        b8 = rsess.bench(_seed_range(seeds))
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b8), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(rsess.markdown(b8), encoding="utf-8", newline="\n")
        g8 = b8["gate"]
        typer.echo(
            f"{len(b8['races'])} session races. react-v8: {g8['react-v8']['reentries']} times "
            f"back in, {g8['react-v8']['footholds_left']} footholds left; revoke: "
            f"{g8['revoke']['reentries']} times back in, {g8['revoke']['footholds_left']} left."
        )
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "7.0":
        from reflex_responder.race import agents as ragent

        b7 = ragent.bench(_seed_range(seeds))
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b7), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(ragent.markdown(b7), encoding="utf-8", newline="\n")
        g7 = b7["gate"]
        typer.echo(
            f"{len(b7['races'])} agent races. react-v7: {g7['react-v7']['keys_stolen']} "
            f"credentials stolen, {g7['react-v7']['false_containments']} false containments; "
            f"hardened: {g7['hardened']['keys_stolen']} stolen."
        )
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "6.0":
        from reflex_responder.race import vendor as rvend

        b6 = rvend.bench(_seed_range(seeds))
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b6), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(rvend.markdown(b6), encoding="utf-8", newline="\n")
        g6 = b6["gate"]
        typer.echo(
            f"{len(b6['races'])} vendor races. react-v6: grant blocked before rotating in "
            f"{g6['order_ok']} of {g6['races']}, all dead in {g6['all_dead']}, "
            f"{g6['loot_used']} loot keys used before it could act."
        )
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "5.0":
        from reflex_responder.race import outbreak as ro

        b5 = ro.bench(_seed_range(seeds))
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b5), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(ro.markdown(b5), encoding="utf-8", newline="\n")
        g = b5["gate"]
        typer.echo(
            f"{len(b5['races'])} outbreak races. react-v5: re-stolen {g['re_stolen']}, "
            f"all dead in {g['all_dead']} of {g['races']}."
        )
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "3.0":
        from reflex_responder.race import bench3

        b3 = bench3.bench(_seed_range(seeds), fixtures=paths)
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.json").write_text(rb.dump(b3), encoding="utf-8", newline="\n")
        (out / "results.md").write_text(bench3.markdown(b3), encoding="utf-8", newline="\n")
        typer.echo(f"{len(b3['contested'])} contested races, {len(b3['profiles'])} v2.0 races.")
        typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")
        return
    if release == "2.0":
        b = bench2.bench(_seed_range(seeds), sweep_seeds=_seed_range(sweep_seeds), fixtures=paths)
        md = bench2.markdown(b)
    else:
        b = rb.bench(_seed_range(seeds), sweep_seeds=_seed_range(sweep_seeds), fixtures=paths)
        md = rb.markdown(b)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(rb.dump(b), encoding="utf-8", newline="\n")
    (out / "results.md").write_text(md, encoding="utf-8", newline="\n")
    wins = sum(r["winner"] == "reflex" for r in b["matrix"])
    typer.echo(f"{len(b['matrix'])} races, {len(b['sweep'])} in the sweep. Reflex won {wins}.")
    typer.echo(f"Results: {out / 'results.md'} and {out / 'results.json'}")


@race_app.command("sessions")
def race_sessions(
    seed: Annotated[
        int, typer.Option(help="The org, its people and the campaign come from this seed.")
    ] = 111,
    contender: Annotated[
        str, typer.Option(help="manual, revoke, react-v8 or blocked.")
    ] = "react-v8",
    out: Annotated[Path, typer.Option(help="Where session-race.json goes.")] = Path("session-race"),
) -> None:
    """Run one session race and write it for Arc (reflex console OUT). Simulated: nothing
    leaves this machine."""
    from reflex_responder.race import sessions as rsess

    try:
        data = rsess.record(seed, contender)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    out.mkdir(parents=True, exist_ok=True)
    path = out / rsess.RACE_FILE
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    over = data["minutes_to_all_evicted"]
    typer.echo(
        f"{contender}, seed {seed}: {data['lures']} lures, {data['phished']} people phished, "
        f"{data['attacker_hours']} attacker hours, {data['reentries']} time(s) back in, "
        + (f"everyone evicted {over / 60:.1f} hours in." if over is not None else "not over.")
    )
    typer.echo(f"Written: {path}. Open it with reflex console {out}")


@race_app.command("trust")
def race_trust(
    seed: Annotated[
        int,
        typer.Option(help="The org, its roles, deploys and attack come from this seed."),
    ] = 111,
    attacker: Annotated[str, typer.Option(help="token, scrape or squat.")] = "token",
    contender: Annotated[
        str, typer.Option(help="manual, revoke, react-v9 or narrowed.")
    ] = "react-v9",
    out: Annotated[Path, typer.Option(help="Where trust-race.json goes.")] = Path("trust-race"),
) -> None:
    """Run one trust race and write it for Arc (reflex console OUT). Simulated: nothing leaves
    this machine."""
    from reflex_responder.race import trust as rtrust

    try:
        data = rtrust.record(seed, attacker, contender)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    out.mkdir(parents=True, exist_ok=True)
    path = out / rtrust.RACE_FILE
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    closed = data["minutes_to_closed"]
    typer.echo(
        f"{attacker} against {contender}, seed {seed}: {data['roles_reached']} of "
        f"{data['roles']} roles reached, {data['attacker_hours']} attacker hours, "
        f"{data['mints_after_revoke']} mints after a revoke, "
        + (f"closed {closed / 60:.1f} hours in." if closed is not None else "not closed.")
    )
    typer.echo(f"Written: {path}. Open it with reflex console {out}")


@race_app.command("agents")
def race_agents(
    seed: Annotated[
        int, typer.Option(help="The org, its agents and the attacker come from this seed.")
    ] = 111,
    contender: Annotated[
        str, typer.Option(help="manual, react-v6, react-v7 or hardened.")
    ] = "react-v7",
    out: Annotated[Path, typer.Option(help="Where agent-race.json goes.")] = Path("agent-race"),
) -> None:
    """Run one agent race and write it for Arc (reflex console OUT). Simulated: nothing leaves
    this machine."""
    from reflex_responder.race import agents as ragent

    try:
        data = ragent.record(seed, contender)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    out.mkdir(parents=True, exist_ok=True)
    path = out / ragent.RACE_FILE
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    dead = data["seconds_to_all_dead"]
    typer.echo(
        f"{contender}, seed {seed}: {data['keys_stolen']} credential(s) stolen, "
        f"{data['keys_used']} used, {data['false_containments']} false containment(s), "
        + (f"all dead {dead // 60} minutes after the theft." if dead is not None else "not over.")
    )
    typer.echo(f"Written: {path}. Open it with reflex console {out}")


@race_app.command("vendor")
def race_vendor(
    seed: Annotated[
        int, typer.Option(help="The company and the attacker come from this seed.")
    ] = 111,
    contender: Annotated[str, typer.Option(help="manual, react-v5 or react-v6.")] = "react-v6",
    out: Annotated[Path, typer.Option(help="Where vendor-race.json goes.")] = Path("vendor-race"),
) -> None:
    """Run one vendor race and write it for Arc (reflex console OUT). Simulated: nothing leaves
    this machine."""
    from reflex_responder.race import vendor as rvend

    try:
        data = rvend.record(seed, contender)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    out.mkdir(parents=True, exist_ok=True)
    path = out / rvend.RACE_FILE
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    dead = data["minutes_to_all_dead"]
    typer.echo(
        f"{contender}, seed {seed}: {data['records_taken']:,} records taken, "
        f"{data['loot_used']} of {data['loot']} keys from them used, "
        + (f"all dead {dead} minutes after the theft." if dead is not None else "not over.")
    )
    typer.echo(f"Written: {path}. Open it with reflex console {out}")


@race_app.command("outbreak")
def race_outbreak(
    seed: Annotated[int, typer.Option(help="The world and the worm come from this seed.")] = 111,
    contender: Annotated[str, typer.Option(help="manual, react-v3 or react-v5.")] = "react-v5",
    out: Annotated[Path, typer.Option(help="Where outbreak-race.json goes.")] = Path(
        "outbreak-race"
    ),
) -> None:
    """Run one outbreak race and write it for Arc (reflex console OUT). Simulated: nothing
    leaves this machine."""
    from reflex_responder.race import outbreak as ro

    try:
        data = ro.record(seed, contender)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    out.mkdir(parents=True, exist_ok=True)
    path = out / ro.RACE_FILE
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    o = data["outcome"]
    dead = o["minutes_to_all_dead"]
    typer.echo(
        f"{contender}, seed {seed}: {o['stolen']} stolen, re-stolen {o['re_stolen']}, "
        f"{o['repos_infected']} repositories pushed to, "
        + (f"all dead {dead} minutes after the IOC." if dead is not None else "not over in 48 h.")
    )
    typer.echo(f"Written: {path}. Open it with reflex console {out}")


outbreak_app = typer.Typer(
    help="Many credentials stolen at once, by a poisoned action or package (v5.0).",
    no_args_is_help=True,
)
app.add_typer(outbreak_app, name="outbreak")


@outbreak_app.command("scope")
def outbreak_scope(
    ioc: Annotated[
        Path,
        typer.Option(
            help="What was compromised, and when: a YAML file (docs/outbreak.md).",
            exists=True,
            dir_okay=False,
        ),
    ],
    workflows: Annotated[
        Path | None,
        typer.Option(
            help="Workflow files: DIR/<owner>/<repo>/[<sha>/].github/workflows/.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    runs: Annotated[
        list[Path] | None,
        typer.Option(
            help="Workflow runs, as GitHub's REST API lists them. Repeatable.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    inventory: Annotated[
        Path | None,
        typer.Option(
            help="What each Actions secret holds: IDs or fingerprints, never values.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    trusts: Annotated[
        Path | None,
        typer.Option(
            help="AWS roles with their trust policies (JSON), for OIDC.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    lockfiles: Annotated[
        Path | None,
        typer.Option(
            help="Lockfiles: DIR/<owner>/<repo>/package-lock.json and the like.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    out: Annotated[Path, typer.Option(help="Where to write exposure.json and exposure.md.")] = Path(
        "outbreak"
    ),
) -> None:
    """Work out which credentials a poisoned action or package could have read: the secrets each
    affected job referenced, its GITHUB_TOKEN, and roles it could assume through OIDC. Reads
    files only. Exits 5 when anything was exposed."""
    from reflex_responder.outbreak import scope as sc

    try:
        data = sc.scope(
            sc.read_ioc(ioc),
            workflows=workflows,
            runs=sc.load_runs(runs) if runs else None,
            inventory=sc.read_inventory(inventory) if inventory else None,
            trusts=sc.read_trusts(trusts) if trusts else None,
            lockfiles=lockfiles,
        )
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    js, md = sc.write(data, out)
    ex = data["exposures"]
    confirmed = sum(1 for e in ex if e["grade"] == "confirmed")
    typer.echo(
        f"{len(data['affected'])} affected job run(s). {len(ex)} exposed: {confirmed} Confirmed, "
        f"{len(ex) - confirmed} Possible."
    )
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    typer.echo(f"Written: {md} and {js}")
    if ex:
        raise typer.Exit(code=EXIT_SIGNALS)


def _queue_outbreak(st: Any, rules: Any, entra_tenant: str | None) -> None:
    """v5.0: while outbreak mode is declared, queue containment for its list before any alert."""
    from reflex_responder.outbreak.mode import active
    from reflex_responder.react.outbreak import enqueue as enqueue_outbreak

    now = datetime.now(UTC)
    d = active(st.folder, now)
    if d is None:
        return
    added, human = enqueue_outbreak(d, rules, st, now=now, entra_tenant=entra_tenant)
    st.save()
    left = d.expires_at - now
    typer.echo(
        f"Outbreak mode {d.id} until {d.expires_at.strftime('%Y-%m-%d %H:%M')} UTC "
        f"({int(left.total_seconds() // 3600)}h left): queued {len(added)} action(s)."
    )
    for a in added:
        why = f"  [unresolved: {a.unresolved}]" if a.unresolved else ""
        typer.echo(f"  wave {a.wave}: {_show(a)}{why}")
    if human:
        typer.echo(f"  {len(human)} Confirmed credential(s) need a person: see the plan.")
    if rules.caps.outbreak == 0:
        typer.echo("  caps.outbreak is 0 in the policy: these stay queued and never run.")


@outbreak_app.command("plan")
def outbreak_plan(
    folder: Annotated[
        Path, typer.Option("--dir", help="The folder reflex outbreak scope wrote.")
    ] = Path("outbreak"),
    inventory: Annotated[
        Path | None,
        typer.Option(help="The secret inventory given to scope.", exists=True, dir_okay=False),
    ] = None,
    reach: Annotated[
        Path | None,
        typer.Option(
            help="What each credential can read: repositories it writes, stores it reads.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Order the exposed credentials into waves: a credential that can read another is rotated
    first, and credentials that read each other together. Reads files only."""
    from reflex_responder.outbreak import plan as op
    from reflex_responder.outbreak import scope as sc

    try:
        exposure = op.read_exposure(folder)
        data = op.make(
            exposure,
            inventory=sc.read_inventory(inventory) if inventory else None,
            reach=op.read_reach(reach) if reach else None,
        )
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    md = op.write(data, folder)
    total = sum(len(w["credentials"]) for w in data["waves"])
    typer.echo(f"{total} credential(s) to rotate in {len(data['waves'])} wave(s).")
    for w in data["waves"]:
        names = ", ".join(c["credential"] for c in w["credentials"])
        typer.echo(f"Wave {w['wave']}: {names}")
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    typer.echo(f"Written: {md}")


@outbreak_app.command("mark")
def outbreak_mark(
    credential: Annotated[
        str, typer.Argument(help="The key ID or fingerprint, as the plan names it.")
    ],
    reason: Annotated[str, typer.Option(help="How it was rotated. Required.")],
    folder: Annotated[Path, typer.Option("--dir", help="The outbreak folder.")] = Path("outbreak"),
    out_of_order: Annotated[
        bool,
        typer.Option(
            "--out-of-order", help="Mark it even though an earlier wave still has open credentials."
        ),
    ] = False,
    heal: Annotated[
        Path | None, typer.Option(help="Where reflex heal verify wrote its proofs.")
    ] = None,
) -> None:
    """Record that a credential was rotated in a way Reflex can't prove (a vendor console, a
    role's sessions revoked). A mark is weaker than a proof, and status says which is which."""
    from reflex_responder.outbreak import plan as op

    try:
        wave = op.mark(
            folder, credential, reason, datetime.now(UTC), out_of_order=out_of_order, heal=heal
        )
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    typer.echo(f"Marked rotated (wave {wave}).")


@outbreak_app.command("status")
def outbreak_status(
    folder: Annotated[Path, typer.Option("--dir", help="The outbreak folder.")] = Path("outbreak"),
    heal: Annotated[
        Path | None, typer.Option(help="Where reflex heal verify wrote its proofs.")
    ] = None,
    state: Annotated[
        Path | None, typer.Option(help="React's state folder, for open foothold asks.")
    ] = None,
) -> None:
    """Is the outbreak over? Exits 0 only when every exposed credential is proven dead or marked
    rotated, and every foothold ask is done; 9 otherwise. Reads files only."""
    from reflex_responder.outbreak import plan as op

    try:
        s = op.status(folder, heal=heal, state=state)
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    total = len(s["credentials"])
    typer.echo(
        f"{s['dead']} of {total} proven dead, {s['marked']} marked rotated, {s['open']} open, "
        f"{s['alive']} still alive. {len(s['asks'])} foothold ask(s) open."
    )
    for r in s["credentials"]:
        if r["state"] in ("open", "alive"):
            typer.echo(f"  wave {r['wave']}: {r['credential']} ({r['label']}): {r['how']}")
    for a in s["asks"]:
        typer.echo(f"  ask {a['id']}: {a['action']}")
    for gap in s["gaps"]:
        typer.echo(f"Gap: {gap}")
    if s["complete"]:
        typer.echo("Outbreak closed: every exposed credential is dead or marked rotated.")
        return
    if s["wave"] is not None:
        typer.echo(f"Now: wave {s['wave']}.")
    raise typer.Exit(code=EXIT_OUTBREAK_OPEN)


@outbreak_app.command("declare")
def outbreak_declare(
    folder: Annotated[Path, typer.Argument(help="The outbreak folder: scoped and planned.")],
    state: StateOpt = DEFAULT_STATE,
    expires: Annotated[str, typer.Option(help="How long it lasts: 90m, 12h. At most 48h.")] = "12h",
    reason: Annotated[str, typer.Option(help="Why. Required; written to the ledger.")] = "",
) -> None:
    """Declare outbreak mode. While it lasts, `reflex react` queues containment for every
    Confirmed exposed credential it can contain, wave by wave, under caps.outbreak. Every other
    guard still applies. Only a person on the command line can declare it."""
    from reflex_responder.outbreak import mode

    try:
        d = mode.declare(
            folder, state, span=mode.parse_span(expires), reason=reason, now=datetime.now(UTC)
        )
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    confirmed = sum(c.grade == "confirmed" for c in d.credentials)
    typer.echo(
        f"Declared {d.id} until {d.expires_at.strftime('%Y-%m-%d %H:%M')} UTC: "
        f"{len(d.credentials)} credential(s), {confirmed} Confirmed."
    )
    typer.echo(f"Exposure list sha256 {d.exposure_sha256}, in the ledger.")
    typer.echo("Run reflex react --apply-due --execute to act; reflex outbreak end to stop.")


@outbreak_app.command("end")
def outbreak_end(
    state: StateOpt = DEFAULT_STATE,
    reason: Annotated[str, typer.Option(help="Why. Required; written to the ledger.")] = "",
) -> None:
    """End outbreak mode now. Actions it queued that haven't run are refused at their next try."""
    from reflex_responder.outbreak import mode

    try:
        d = mode.end(state, reason=reason, now=datetime.now(UTC))
    except (ValueError, OSError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    typer.echo(f"Ended {d.id}.")


vendor_app = typer.Typer(
    help="A vendor you connected was breached: its grants, its pulls, its loot (v6.0).",
    no_args_is_help=True,
)
app.add_typer(vendor_app, name="vendor")


@vendor_app.command("grants")
def vendor_grants(
    out: Annotated[Path, typer.Option(help="Where to write grants.json and grants.md.")] = Path(
        "vendor"
    ),
    entra: Annotated[
        Path | None,
        typer.Option(
            help="A folder of Graph exports: servicePrincipals.json, oauth2PermissionGrants.json, "
            "appRoleAssignments.json, signInActivity.json.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    entra_tenant: Annotated[
        str | None, typer.Option(help="Your Entra tenant ID, to tell your own apps apart.")
    ] = None,
    github: Annotated[
        Path | None,
        typer.Option(help="gh api /orgs/ORG/installations, as JSON.", exists=True, dir_okay=False),
    ] = None,
    salesforce: Annotated[
        Path | None,
        typer.Option(help="sf data query --json over OauthToken.", exists=True, dir_okay=False),
    ] = None,
) -> None:
    """List every integration in your estate, what it can reach and when it was last used.
    Files only: docs/vendor.md gives the export commands."""
    from reflex_responder.vendor import grants as vg

    try:
        data = vg.inventory(
            entra=entra,
            tenant=entra_tenant,
            github=github,
            salesforce=salesforce,
            now=datetime.now(UTC),
        )
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    js, md = vg.write(data, out)
    rows = data["grants"]
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    risky = sum(bool(g["risks"]) for g in rows)
    typer.echo(
        f"{len(rows)} grant(s), {sum(g['reach'] == 'admin' for g in rows)} with admin reach, "
        f"{risky} with a standing risk."
    )
    typer.echo(f"Written: {md} and {js}")


@vendor_app.command("scope")
def vendor_scope(
    advisory: Annotated[
        Path,
        typer.Option(help="What the vendor or an advisory says: docs/vendor.md.", exists=True),
    ],
    grants: Annotated[
        Path, typer.Option(help="The folder reflex vendor grants wrote.", exists=True)
    ] = Path("vendor"),
    shared: Annotated[
        Path | None,
        typer.Option(
            help="Credentials you gave the vendor: IDs or fingerprints, never values.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    loot: Annotated[
        Path | None,
        typer.Option(help="The folder reflex vendor loot wrote.", exists=True, file_okay=False),
    ] = None,
    out: Annotated[Path, typer.Option(help="The outbreak folder to write.")] = Path("outbreak"),
) -> None:
    """Match a vendor advisory to your grants, the credentials you gave the vendor and what was
    found in the data, and write an outbreak list: then reflex outbreak plan, declare, status."""
    from reflex_responder.vendor import scope as vs

    try:
        adv = vs.read_advisory(advisory)
        data, reach = vs.scope(
            adv,
            vs.read_grants(grants),
            shared=vs.read_shared(shared) if shared else None,
            loot=vs.read_loot(loot) if loot else None,
        )
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    js, md, rf = vs.write(data, reach, out)
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    ex = data["exposures"]
    grants_n = sum(e["kind"] in vs.GRANT_KINDS.values() for e in ex)
    confirmed = sum(e["grade"] == "confirmed" for e in ex)
    typer.echo(
        f"{grants_n} grant(s) and {len(ex) - grants_n} other credential(s) exposed: "
        f"{confirmed} Confirmed, {len(ex) - confirmed} Possible."
    )
    typer.echo(f"Written: {md}, {js} and {rf}")
    typer.echo(f"Next: reflex outbreak plan --dir {out} --reach {rf}")


@vendor_app.command("hunt")
def vendor_hunt(
    logs: Annotated[list[Path], typer.Argument(help="Log files, as reflex sense reads them.")],
    advisory: Annotated[
        Path, typer.Option(help="The advisory reflex vendor scope read.", exists=True)
    ],
    out: Annotated[Path, typer.Option(help="Where to write hunt.json and hunt.md.")] = Path(
        "vendor"
    ),
) -> None:
    """List every log event matching the advisory: its networks and user agents (Confirmed),
    and its apps in its window from anywhere else (Possible). Exits 5 on a Confirmed match."""
    from reflex_responder.sense.logs import LogFormatError
    from reflex_responder.vendor import hunt as vh
    from reflex_responder.vendor import scope as vs

    try:
        data = vh.hunt(vs.read_advisory(advisory), logs)
    except (OSError, ValueError, KeyError, LogFormatError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    js, md = vh.write(data, out)
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    confirmed = [h for h in data["hits"] if h["grade"] == "confirmed"]
    for h in data["hits"]:
        typer.echo(
            f"{h['grade'].capitalize()}: {h['credential']}, {h['events']} event(s) "
            f"{h['first']} to {h['last']}"
        )
    typer.echo(f"Written: {md} and {js}")
    if confirmed:
        raise typer.Exit(code=EXIT_SIGNALS)


@vendor_app.command("loot")
def vendor_loot(
    export: Annotated[
        Path,
        typer.Option(
            help="An export of the records the grant could read: CSV, JSON or JSONL, one file "
            "per object.",
            exists=True,
            file_okay=False,
        ),
    ],
    platform: Annotated[str, typer.Option(help="Where the records came from.")] = "salesforce",
    out: Annotated[Path, typer.Option(help="Where to write loot.jsonl and loot.md.")] = Path(
        "vendor"
    ),
) -> None:
    """Search what was taken for credentials, as the attacker would. Values stay in memory:
    loot.jsonl holds key IDs, hashed tokens and fingerprints. Exits 5 if any are found."""
    from reflex_responder.sanitize import UnsafeFixture
    from reflex_responder.vendor import loot as vl

    try:
        data = vl.scan(export, platform)
        js, md = vl.write(data, out)
    except UnsafeFixture:
        typer.echo("Error: a finding still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    found = data["found"]
    confirmed = [f for f in found if f["grade"] == "confirmed"]
    typer.echo(
        f"{data['records']} record(s) searched: {len(confirmed)} credential(s) and "
        f"{len(found) - len(confirmed)} possible password(s)."
    )
    for f in found:
        shown = f["display"] or f["fingerprint"]
        typer.echo(f"  {f['grade'].capitalize()}: {f['label']} {shown}, {f['where']}")
    typer.echo(f"Written: {md} and {js}")
    if found:
        raise typer.Exit(code=EXIT_SIGNALS)


agents_app = typer.Typer(
    help="v7.0: the credentials your AI agents hold, and who can steer them. Files only.",
    no_args_is_help=True,
)
app.add_typer(agents_app, name="agents")


@agents_app.command("inventory")
def agents_inventory(
    out: Annotated[Path, typer.Option(help="Where to write agents.json and agents.md.")] = Path(
        "agents"
    ),
    configs: Annotated[
        Path | None,
        typer.Option(
            help="A folder of agent configs: MCP client configs and .env files.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    workflows: Annotated[
        Path | None,
        typer.Option(
            help="Workflow files under OWNER/REPO/.github/workflows/ (v5.0's layout).",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    agents: Annotated[
        Path | None,
        typer.Option(help="agents.yaml: which steps are agents.", exists=True, dir_okay=False),
    ] = None,
    inventory: Annotated[
        Path | None,
        typer.Option(
            help="What each Actions secret holds (v5.0's inventory.yaml).",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    reach: Annotated[
        Path | None,
        typer.Option(
            help="What each credential can read (v5.0's reach.yaml).", exists=True, dir_okay=False
        ),
    ] = None,
) -> None:
    """List every agent, the credentials it holds and who can steer it. Values stay in memory:
    agents.json holds key IDs, hashed tokens and fingerprints."""
    from reflex_responder.agents import inventory as ai
    from reflex_responder.outbreak.plan import read_reach
    from reflex_responder.outbreak.scope import read_inventory
    from reflex_responder.sanitize import UnsafeFixture

    try:
        data = ai.inventory(
            configs=configs,
            workflows=workflows,
            markers=ai.read_markers(agents) if agents else None,
            inv=read_inventory(inventory) if inventory else None,
            reach=read_reach(reach) if reach else None,
        )
        js, md = ai.write(data, out)
    except UnsafeFixture:
        typer.echo("Error: a finding still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    rows = data["agents"]
    typer.echo(
        f"{len(rows)} agent(s): {sum(a['injectable'] for a in rows)} injectable, "
        f"{sum(any(r['kind'] == 'plaintext' for r in a['risks']) for a in rows)} with a "
        "credential in plain text."
    )
    typer.echo(f"Written: {md} and {js}")


@agents_app.command("scope")
def agents_scope(
    agents: Annotated[
        Path, typer.Option(help="The folder reflex agents inventory wrote.", exists=True)
    ],
    runs: Annotated[
        list[Path] | None,
        typer.Option(help="Workflow runs from GitHub's REST API, as JSON.", exists=True),
    ] = None,
    members: Annotated[
        Path | None,
        typer.Option(help="gh api orgs/ORG/members --paginate, as JSON.", exists=True),
    ] = None,
    incident: Annotated[
        Path | None,
        typer.Option(help="incident.yaml: the window, and runs or accounts known to be it."),
    ] = None,
    host: Annotated[
        Path | None,
        typer.Option(
            help="Agent configs copied from an infected machine: all of it is exposed.",
            exists=True,
            file_okay=False,
        ),
    ] = None,
    reach: Annotated[
        Path | None,
        typer.Option(help="What each credential can read (v5.0's reach.yaml).", exists=True),
    ] = None,
    out: Annotated[Path, typer.Option(help="Where exposure.json goes.")] = Path("outbreak"),
) -> None:
    """Turn an injection or an infected machine into an outbreak list, so reflex outbreak plan,
    declare and status work unchanged. Exits 5 if anything is Confirmed exposed."""
    from reflex_responder.agents import inventory as ai
    from reflex_responder.agents import scope as asc
    from reflex_responder.outbreak.plan import read_reach
    from reflex_responder.sanitize import UnsafeFixture

    try:
        data, reach_rows = asc.scope(
            ai.read(agents),
            runs=asc.load_runs(runs) if runs else None,
            members=asc.read_members(members) if members else None,
            incident=asc.read_incident(incident) if incident else None,
            host=ai.inventory(configs=host) if host else None,
            reach=read_reach(reach) if reach else None,
        )
        js, md, _ = asc.write(data, reach_rows, out)
    except UnsafeFixture:
        typer.echo("Error: a finding still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    ex = data["exposures"]
    confirmed = sum(e["grade"] == "confirmed" for e in ex)
    typer.echo(
        f"{data['outsider_runs']} outsider run(s) of an injectable agent. {len(ex)} credential(s) "
        f"exposed: {confirmed} Confirmed, {len(ex) - confirmed} Possible."
    )
    typer.echo(f"Written: {md} and {js}")
    typer.echo(f"Next: reflex outbreak plan --dir {out} --reach {out / asc.REACH_FILE}")
    if confirmed:
        raise typer.Exit(code=EXIT_SIGNALS)


@agents_app.command("harden")
def agents_harden(
    agents: Annotated[
        Path, typer.Option(help="The folder reflex agents inventory wrote.", exists=True)
    ],
    out: Annotated[Path, typer.Option(help="Where harden.md goes.")] = Path("agents"),
) -> None:
    """Print the change that removes each agent risk, as a snippet. Edits nothing."""
    from reflex_responder.agents import harden as ah
    from reflex_responder.agents import inventory as ai

    try:
        path = ah.write(ai.read(agents), out)
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    typer.echo(f"Written: {path}")


@agents_app.command("check")
def agents_check(
    agents: Annotated[
        Path, typer.Option(help="The folder reflex agents inventory wrote.", exists=True)
    ],
) -> None:
    """For CI: exits 5 while any agent is injectable or holds a credential in plain text."""
    from reflex_responder.agents import harden as ah
    from reflex_responder.agents import inventory as ai

    try:
        data = ai.read(agents)
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    bad = ah.failures(data)
    for where, kind in bad:
        typer.echo(f"FAIL {kind}: {where}")
    if bad:
        typer.echo(f"{len(bad)} risk(s) to fix: reflex agents harden prints the change.")
        raise typer.Exit(code=EXIT_SIGNALS)
    typer.echo(f"OK: {len(data['agents'])} agent(s), none injectable or in plain text.")


sessions_app = typer.Typer(
    help="v8.0: what a phished sign-in left behind, and its eviction in an order that holds. "
    "Files only: Reflex revokes, deletes and resets nothing.",
    no_args_is_help=True,
)
app.add_typer(sessions_app, name="sessions")


@sessions_app.command("scope")
def sessions_scope(
    logs: Annotated[
        list[Path],
        typer.Argument(
            help="Entra sign-ins and audit records, the GitHub audit log, and CloudTrail from "
            "IAM Identity Center, as exported.",
            exists=True,
            dir_okay=False,
        ),
    ],
    users: Annotated[
        Path | None,
        typer.Option(help="users.json: each person's Entra, GitHub and AWS IDs.", exists=True),
    ] = None,
    incident: Annotated[
        Path | None,
        typer.Option(help="incident.yaml: the window, the attacker's networks, a device pattern."),
    ] = None,
    out: Annotated[Path, typer.Option(help="Where sessions.json goes.")] = Path("sessions"),
) -> None:
    """List, per phished person, every device, method, session, OAuth token and portal session
    the attacker holds. Exits 5 if anything is Confirmed."""
    from reflex_responder.sanitize import UnsafeFixture
    from reflex_responder.sessions import scope as ss
    from reflex_responder.sessions import signins as si

    try:
        data = ss.scope(
            si.load(logs),
            people=ss.read_people(users) if users else None,
            incident=ss.read_incident(incident) if incident else None,
        )
        js, md = ss.write(data, out)
    except UnsafeFixture:
        typer.echo("Error: a finding still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    holds = [h for p in data["people"] for h in p["holds"]]
    confirmed = sum(h["grade"] == "confirmed" for h in holds)
    typer.echo(
        f"{len(data['people'])} person(s) phished. {len(holds)} foothold(s): {confirmed} "
        f"Confirmed, {len(holds) - confirmed} Possible. A password reset ends none on its own."
    )
    typer.echo(f"Written: {md} and {js}")
    if confirmed:
        raise typer.Exit(code=EXIT_SIGNALS)


@sessions_app.command("plan")
def sessions_plan(
    folder: Annotated[
        Path, typer.Option("--dir", help="The folder reflex sessions scope wrote.")
    ] = Path("sessions"),
) -> None:
    """Write evict.md and evict.json: per person and provider, the steps in the order that
    holds (devices before sessions before the password). Reflex takes none of them."""
    from reflex_responder.sanitize import UnsafeFixture
    from reflex_responder.sessions import evict as ev
    from reflex_responder.sessions import scope as ss

    try:
        data = ev.plan(ss.read(folder))
        md = ev.write(data, folder)
    except UnsafeFixture:
        typer.echo("Error: a step still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    people = {s["person"] for s in data["steps"]}
    typer.echo(f"{len(data['steps'])} step(s) for {len(people)} person(s). Written: {md}")


@sessions_app.command("mark")
def sessions_mark(
    step: Annotated[str, typer.Argument(help="The step's number, as evict.md shows it.")],
    reason: Annotated[str, typer.Option(help="How it was done. Required.")],
    folder: Annotated[Path, typer.Option("--dir", help="The sessions folder.")] = Path("sessions"),
    at: Annotated[
        str | None, typer.Option(help="When it was done (ISO 8601); default now.")
    ] = None,
) -> None:
    """Record a step done. Refuses while an earlier step of the same person and provider is
    open: a device left in place gets back in after sessions are revoked."""
    from reflex_responder.sessions import evict as ev

    when = _parse_time(at) if at else datetime.now(UTC)
    try:
        done = ev.mark(folder, step, reason, when or datetime.now(UTC))
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    typer.echo(f"Marked step {done['id']} done ({done['kind']}, {done['person']}).")


@sessions_app.command("status")
def sessions_status(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Sign-in, audit, GitHub audit and Identity Center logs from after the marks.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    folder: Annotated[Path, typer.Option("--dir", help="The sessions folder.")] = Path("sessions"),
    users: Annotated[
        Path | None, typer.Option(help="The users.json scope was given.", exists=True)
    ] = None,
) -> None:
    """Is it over? Exits 0 only when every step is marked, nothing switched off is used again
    in the logs given, and each provider's logs reach past its last mark; 9 otherwise."""
    from reflex_responder.sessions import evict as ev
    from reflex_responder.sessions import scope as ss
    from reflex_responder.sessions import signins as si

    try:
        s = ev.status(
            folder,
            si.load(logs or []),
            ss.read_people(users) if users else None,
        )
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for r in s["reopened"]:
        typer.echo(f"Reopened step {r['id']}: {r['why']}")
    for g in s["gaps"]:
        typer.echo(f"Gap: {g}")
    if s["over"]:
        typer.echo(f"Over: all {s['steps']} step(s) done, and nothing evicted was used again.")
        return
    typer.echo(f"Not over: {len(s['open'])} of {s['steps']} step(s) open.")
    raise typer.Exit(code=EXIT_OUTBREAK_OPEN)


@sessions_app.command("check")
def sessions_check(
    ca: Annotated[
        Path,
        typer.Option(
            help='Conditional Access policies exported from Graph, as {"value": [...]}.',
            exists=True,
        ),
    ],
) -> None:
    """Fail (exit 5) unless an enabled Conditional Access policy blocks device code sign-in for
    all users; warn when security info or device registration isn't protected. Prints the
    policy that would fix it. Never edits a policy."""
    from reflex_responder.sessions import check as sc

    try:
        result = sc.check(sc.read(ca))
    except (OSError, ValueError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    typer.echo(f"Read {result.policies} Conditional Access polic(ies).")
    for line in result.lines():
        typer.echo(line)
    if not result.ok:
        typer.echo("Create this policy (report-only first, then enabled):")
        typer.echo(sc.fix_json())
        raise typer.Exit(code=EXIT_SIGNALS)


trust_app = typer.Typer(
    help="v9.0: every role and application a GitHub token can mint into, and closing a trust "
    "in an order that holds. Files only: Reflex edits no trust.",
    no_args_is_help=True,
)
app.add_typer(trust_app, name="trust")


@trust_app.command("map")
def trust_map(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(
            help="CloudTrail and Entra service principal sign-ins: who minted through each trust.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    aws: Annotated[
        Path | None,
        typer.Option(
            help="aws iam get-account-authorization-details --filter Role, as JSON.", exists=True
        ),
    ] = None,
    entra: Annotated[
        Path | None,
        typer.Option(help="Entra applications with their federated credentials.", exists=True),
    ] = None,
    repos: Annotated[
        Path | None,
        typer.Option(help="The owner's repositories, from GitHub's REST API.", exists=True),
    ] = None,
    out: Annotated[Path, typer.Option(help="Where trust.json goes.")] = Path("trust"),
    before: Annotated[
        str | None,
        typer.Option(
            help="The incident's start (ISO 8601). A subject first seen after it is listed "
            "but not kept in the narrowed trust: it may be the attacker's."
        ),
    ] = None,
) -> None:
    """List every AWS role and Entra application a GitHub token can mint into, graded by how
    much of GitHub it accepts. Exits 5 if any trust fails the check."""
    from reflex_responder.sanitize import UnsafeFixture
    from reflex_responder.trust import exchanges as tx
    from reflex_responder.trust import map as tm

    if aws is None and entra is None:
        typer.echo("Error: give --aws, --entra or both.", err=True)
        raise typer.Exit(code=EXIT_ERROR)
    try:
        cut = datetime.fromisoformat(before.replace("Z", "+00:00")) if before else None
        if cut is not None and cut.tzinfo is None:
            raise ValueError("--before: give a time zone, such as 2026-12-07T09:00:00Z.")
        data = tm.build(
            aws=json.loads(aws.read_text("utf-8")) if aws else None,
            entra=json.loads(entra.read_text("utf-8")) if entra else None,
            inventory=tm.read_inventory(repos) if repos else None,
            exchanges=tx.load(logs) if logs else None,
            before=cut,
        )
        js, md = tm.write(data, out)
    except UnsafeFixture:
        typer.echo("Error: a finding still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError, KeyError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    bad = [t for t in data["trusts"] if t["fails"]]
    typer.echo(
        f"{len(data['trusts'])} GitHub trust(s), {len(bad)} too wide; "
        f"{len(data['other'])} other federated trust(s) listed."
    )
    typer.echo(f"Written: {md} and {js}")
    if bad:
        raise typer.Exit(code=EXIT_SIGNALS)


@trust_app.command("check")
def trust_check(
    folder: Annotated[
        Path, typer.Option("--dir", help="The folder reflex trust map wrote.")
    ] = Path("trust"),
) -> None:
    """Fail (exit 5) on a trust open to any repository, a whole owner or pull requests, or
    naming a repository that no longer exists. Prints the narrowed trust; edits nothing."""
    from reflex_responder.trust import map as tm

    try:
        data = tm.read(folder)
    except (OSError, ValueError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    bad = 0
    for t in data["trusts"]:
        for why in t["fails"]:
            typer.echo(f"FAIL {t['name']}: {why}")
        for why in t["warns"]:
            typer.echo(f"WARN {t['name']}: {why}")
        if t["fails"]:
            bad += 1
            n = t["narrowed"]
            fix = n.get("condition") or n.get("credentials")
            if fix:
                typer.echo(json.dumps(fix, indent=2))
            for todo in n["todo"]:
                typer.echo(f"  To do: {todo}")
    for gap in data["gaps"]:
        typer.echo(f"Gap: {gap}")
    if bad:
        typer.echo(f"{bad} trust(s) too wide. Apply the narrowed trust; Reflex changes nothing.")
        raise typer.Exit(code=EXIT_SIGNALS)
    typer.echo(f"OK: {len(data['trusts'])} trust(s), none too wide.")


def _trust_logs(logs: list[Path] | None) -> tuple[list[Any], list[Any], list[Any]]:
    """Exchanges, lineage children and events from the logs given to close and status."""
    from reflex_responder.sense.logs import load_all
    from reflex_responder.trust import exchanges as tx

    if not logs:
        return [], [], []
    files = load_all(logs)
    return (
        tx.load(logs),
        [m for f in files for m in f.made],
        sorted((e for f in files for e in f.events), key=lambda e: e.time),
    )


@trust_app.command("close")
def trust_close(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(
            help="CloudTrail and Entra sign-ins: who minted, and what their sessions made.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    folder: Annotated[
        Path, typer.Option("--dir", help="The folder reflex trust map wrote.")
    ] = Path("trust"),
    name: Annotated[
        list[str] | None,
        typer.Option("--trust", help="Close this trust (role name, ARN or ID). Repeatable."),
    ] = None,
) -> None:
    """Write close.md and close.json: per trust, the steps in the order that holds (narrow the
    trust, then revoke what it minted, then review what that made). Reflex takes none of them."""
    from reflex_responder.sanitize import UnsafeFixture
    from reflex_responder.sense.logs import LogFormatError
    from reflex_responder.trust import close as tc
    from reflex_responder.trust import map as tm

    try:
        exchanges, made, _ = _trust_logs(logs)
        data = tc.plan(tm.read(folder), exchanges, made, names=name or [])
        md = tc.write(data, folder)
    except UnsafeFixture:
        typer.echo("Error: a step still looked like a secret; nothing was written.", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    except (OSError, ValueError, KeyError, LogFormatError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    if not logs:
        typer.echo("Gap: no logs given, so what each trust's sessions made is not listed.")
    typer.echo(f"{len(data['trusts'])} trust(s) to close in {len(data['steps'])} step(s).")
    typer.echo(f"Written: {md}. Mark each step with reflex trust mark STEP --reason ...")


@trust_app.command("mark")
def trust_mark(
    step: Annotated[str, typer.Argument(help="The step number from close.md.")],
    reason: Annotated[str, typer.Option(help="How it was done, and by whom.")] = "",
    folder: Annotated[Path, typer.Option("--dir", help="The trust folder.")] = Path("trust"),
) -> None:
    """Record a step done. Refuses while an earlier step of the same trust is open: revoking
    sessions while the trust is open lets the attacker mint a new one."""
    from reflex_responder.trust import close as tc

    try:
        done = tc.mark(folder, step, reason, datetime.now(UTC))
    except (OSError, ValueError) as e:
        typer.echo(f"Refused: {e}", err=True)
        raise typer.Exit(code=EXIT_REFUSED) from None
    typer.echo(f"Step {done['id']} ({done['kind']}) marked done at {done['done_at']}.")


@trust_app.command("status")
def trust_status(
    logs: Annotated[
        list[Path] | None,
        typer.Argument(
            help="CloudTrail and Entra sign-ins from after the marks.", exists=True, dir_okay=False
        ),
    ] = None,
    folder: Annotated[Path, typer.Option("--dir", help="The trust folder.")] = Path("trust"),
) -> None:
    """Does every closed trust hold? Exits 9 while a step is open, a closed trust minted again
    or an older session worked after the revoke, or the logs don't reach past the marks."""
    from reflex_responder.sense.logs import LogFormatError
    from reflex_responder.trust import close as tc

    try:
        exchanges, _, events = _trust_logs(logs)
        result = tc.status(folder, exchanges, events)
    except (OSError, ValueError, KeyError, LogFormatError) as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None
    for r in result["reopened"]:
        typer.echo(f"Reopened step {r['id']}: {r['why']}")
    for gap in result["gaps"]:
        typer.echo(f"Gap: {gap}")
    if result["held"]:
        typer.echo(f"Held: all {result['steps']} step(s) done, and nothing minted or used again.")
        return
    typer.echo(f"Not held: {len(result['open'])} step(s) open.")
    raise typer.Exit(code=EXIT_OUTBREAK_OPEN)
