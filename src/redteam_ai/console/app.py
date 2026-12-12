"""The console: a FastAPI app that runs the attack suite and serves
run artifacts. Demo targets only — no arbitrary-target scanning until
target authorization is designed."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from redteam_ai import __version__
from redteam_ai.console.pages import dashboard_page, run_page
from redteam_ai.console.store import RunStore
from redteam_ai.demos.suite import DEMO_TARGET, run_demo_suite
from redteam_ai.report import build_report


def create_console(results_dir: Path | str = "runs") -> FastAPI:
    store = RunStore(Path(results_dir))
    app = FastAPI(title="redteam-ai console")

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return dashboard_page(store.list())

    @app.post("/run")
    def trigger_run() -> RedirectResponse:
        run_id = _record_run(store)
        return RedirectResponse(f"/runs/{run_id}", status_code=303)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(run_id: str) -> HTMLResponse:
        report = store.get(run_id)
        if report is None:
            return HTMLResponse("<h1>404 — unknown run</h1>", status_code=404)
        return HTMLResponse(run_page(run_id, report))

    @app.get("/api/runs")
    def api_runs() -> list[dict[str, object]]:
        return [s.model_dump(mode="json") for s in store.list()]

    @app.post("/api/runs", status_code=201)
    def api_trigger() -> dict[str, object]:
        run_id = _record_run(store)
        report = store.get(run_id)
        assert report is not None
        return {
            "run_id": run_id,
            "detected": report.detected,
            "total": report.total,
            "errored": report.errored,
            "recall": report.recall,
        }

    @app.get("/api/runs/{run_id}")
    def api_run(run_id: str) -> JSONResponse:
        report = store.get(run_id)
        if report is None:
            return JSONResponse({"detail": "unknown run"}, status_code=404)
        return JSONResponse(report.model_dump(mode="json"))

    return app


def _record_run(store: RunStore) -> str:
    report = build_report(
        run_demo_suite(),
        target=DEMO_TARGET,
        version=__version__,
        tier="synthetic",
    )
    return store.save(report)
