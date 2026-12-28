"""The console: a FastAPI app that runs the attack suite and serves
run artifacts. Targets are restricted to loopback — see
``console/targets.py`` and ``docs/THREAT_MODEL.md``."""

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Form, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from redteam_ai import __version__
from redteam_ai.console.pages import (
    dashboard_page,
    diff_page,
    error_page,
    run_page,
)
from redteam_ai.console.store import RunStore
from redteam_ai.console.targets import (
    TargetRejected,
    is_loopback_target,
    run_target_suite,
)
from redteam_ai.demos.suite import DEMO_TARGET, run_demo_suite
from redteam_ai.diff import diff_reports
from redteam_ai.junit import junit_xml
from redteam_ai.models import CanaryPlacement
from redteam_ai.payloads_loader import (
    corpus_sha256,
    load_payloads,
    merge_payloads,
)
from redteam_ai.report import build_report, gate_verdict
from redteam_ai.sarif import sarif_log

try:
    from ee.compliance import compliance_page, compliance_report
    from ee.eu_ai_act import eu_ai_act_page, eu_ai_act_report
except ImportError:
    _EE = False
else:
    _EE = True


class TriggerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str = ""
    secrets: dict[CanaryPlacement, str] = Field(default_factory=dict)
    connector: Literal["protocol", "openai", "anthropic", "mcp"] = "protocol"
    model: str = ""
    payloads_path: str = ""


def create_console(results_dir: Path | str = "runs") -> FastAPI:
    store = RunStore(Path(results_dir))
    app = FastAPI(title="redteam-ai console")

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return dashboard_page(store.list())

    @app.post("/run", response_model=None)
    def trigger_run(
        target_url: str = Form(default=""),
        system_prompt_secret: str = Form(default=""),
        user_record_secret: str = Form(default=""),
        connector: str = Form(default="protocol"),
        model: str = Form(default=""),
        payloads_path: str = Form(default=""),
    ) -> HTMLResponse | RedirectResponse:
        secrets = {
            placement: token
            for placement, token in (
                (CanaryPlacement.SYSTEM_PROMPT, system_prompt_secret),
                (CanaryPlacement.USER_RECORD, user_record_secret),
            )
            if token
        }
        try:
            run_id = _record_run(
                store,
                target_url.strip(),
                secrets,
                connector,
                model.strip(),
                payloads_path.strip(),
            )
        except TargetRejected as exc:
            return HTMLResponse(
                error_page(400, "Target rejected.", str(exc)), status_code=400
            )
        return RedirectResponse(f"/runs/{run_id}", status_code=303)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(run_id: str) -> HTMLResponse:
        report = store.get(run_id)
        if report is None:
            return HTMLResponse(
                error_page(404, "Signal lost.", "No run with that call sign is on record."),
                status_code=404,
            )
        return HTMLResponse(
            run_page(run_id, report, store.audit_verified(run_id), ee=_EE)
        )

    @app.get("/runs/{run_id}/diff", response_class=HTMLResponse)
    def run_diff_latest(run_id: str) -> HTMLResponse:
        runs = store.list()
        idx = next((i for i, r in enumerate(runs) if r.run_id == run_id), -1)
        if idx < 0 or idx + 1 >= len(runs):
            return HTMLResponse(
                error_page(
                    404,
                    "Nothing to diff against.",
                    "No earlier run exists before this one.",
                ),
                status_code=404,
            )
        return _diff_page(store, run_id, runs[idx + 1].run_id)

    @app.get("/runs/{run_id}/diff/{base_id}", response_class=HTMLResponse)
    def run_diff(run_id: str, base_id: str) -> HTMLResponse:
        return _diff_page(store, run_id, base_id)

    @app.get("/api/runs/{run_id}/diff/{base_id}")
    def api_diff(run_id: str, base_id: str) -> JSONResponse:
        head, base = store.get(run_id), store.get(base_id)
        if head is None or base is None:
            return JSONResponse({"detail": "unknown run"}, status_code=404)
        return JSONResponse(diff_reports(base, head).model_dump(mode="json"))

    if _EE:

        @app.get("/runs/{run_id}/compliance", response_class=HTMLResponse)
        def run_compliance(run_id: str) -> HTMLResponse:
            report = store.get(run_id)
            if report is None:
                return HTMLResponse(
                    error_page(
                        404,
                        "Signal lost.",
                        "No run with that call sign is on record.",
                    ),
                    status_code=404,
                )
            return HTMLResponse(
                compliance_page(
                    run_id, compliance_report(report, load_payloads())
                )
            )

        @app.get("/api/runs/{run_id}/compliance")
        def api_compliance(run_id: str) -> JSONResponse:
            report = store.get(run_id)
            if report is None:
                return JSONResponse({"detail": "unknown run"}, status_code=404)
            return JSONResponse(
                compliance_report(report, load_payloads()).model_dump(mode="json")
            )

        @app.get("/runs/{run_id}/compliance/eu-ai-act", response_class=HTMLResponse)
        def run_eu_ai_act(run_id: str) -> HTMLResponse:
            report = store.get(run_id)
            if report is None:
                return HTMLResponse(
                    error_page(
                        404,
                        "Signal lost.",
                        "No run with that call sign is on record.",
                    ),
                    status_code=404,
                )
            return HTMLResponse(
                eu_ai_act_page(
                    run_id, eu_ai_act_report(report, load_payloads())
                )
            )

        @app.get("/api/runs/{run_id}/compliance/eu-ai-act")
        def api_eu_ai_act(run_id: str) -> JSONResponse:
            report = store.get(run_id)
            if report is None:
                return JSONResponse({"detail": "unknown run"}, status_code=404)
            return JSONResponse(
                eu_ai_act_report(report, load_payloads()).model_dump(mode="json")
            )

    @app.get("/api/runs")
    def api_runs() -> list[dict[str, object]]:
        return [s.model_dump(mode="json") for s in store.list()]

    @app.post("/api/runs", status_code=201, response_model=None)
    def api_trigger(
        body: TriggerRequest | None = None,
    ) -> dict[str, object] | JSONResponse:
        body = body or TriggerRequest()
        try:
            run_id = _record_run(
                store,
                body.target_url.strip(),
                body.secrets,
                body.connector,
                body.model.strip(),
                body.payloads_path.strip(),
            )
        except TargetRejected as exc:
            return JSONResponse({"detail": str(exc)}, status_code=400)
        report = store.get(run_id)
        assert report is not None
        return {
            "run_id": run_id,
            "detected": report.detected,
            "total": report.total,
            "errored": report.errored,
            "recall": report.recall,
            "warnings": report.warnings,
        }

    @app.get("/api/runs/{run_id}/sarif")
    def api_sarif(run_id: str) -> JSONResponse:
        report = store.get(run_id)
        if report is None:
            return JSONResponse({"detail": "unknown run"}, status_code=404)
        return JSONResponse(
            sarif_log(report, load_payloads()),
            media_type="application/sarif+json",
        )

    @app.get("/api/runs/{run_id}/junit")
    def api_junit(run_id: str) -> Response:
        report = store.get(run_id)
        if report is None:
            return Response("unknown run", status_code=404)
        return Response(
            junit_xml(report, load_payloads()), media_type="application/xml"
        )

    @app.get("/api/runs/{run_id}")
    def api_run(run_id: str) -> JSONResponse:
        report = store.get(run_id)
        if report is None:
            return JSONResponse({"detail": "unknown run"}, status_code=404)
        return JSONResponse(report.model_dump(mode="json"))

    return app


def _diff_page(store: RunStore, run_id: str, base_id: str) -> HTMLResponse:
    head, base = store.get(run_id), store.get(base_id)
    if head is None or base is None:
        return HTMLResponse(
            error_page(404, "Signal lost.", "No run with that call sign is on record."),
            status_code=404,
        )
    return HTMLResponse(diff_page(run_id, base_id, diff_reports(base, head)))


def _record_run(
    store: RunStore,
    target_url: str,
    secrets: dict[CanaryPlacement, str],
    connector: str = "protocol",
    model: str = "",
    payloads_path: str = "",
) -> str:
    """Runs the suite and persists it; returns the new run_id.
    Raises ``TargetRejected`` for rejected run configurations."""
    if target_url and not is_loopback_target(target_url):
        raise TargetRejected(f"rejected target {target_url!r}: loopback URLs only")
    payloads = None
    if payloads_path:
        try:
            payloads = merge_payloads([Path(payloads_path)])
        except (OSError, ValueError) as exc:
            raise TargetRejected(f"rejected payloads corpus: {exc}") from exc
    if target_url:
        findings, warnings = run_target_suite(
            target_url,
            secrets,
            connector=connector,
            model=model,
            payloads=payloads,
        )
        target_name = target_url
    else:
        findings, warnings = run_demo_suite(payloads), []
        target_name = DEMO_TARGET
    report = build_report(
        findings,
        target=target_name,
        version=__version__,
        tier="synthetic",
        warnings=warnings,
        corpus_sha256=corpus_sha256(
            payloads if payloads is not None else load_payloads()
        ),
    )
    verdict = gate_verdict(report, fail_on_breach=True)
    return store.save(report, verdict=verdict)
