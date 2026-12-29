"""Serve the built web app from the API's own origin."""
from pathlib import Path

from fastapi import FastAPI
from starlette.responses import FileResponse
from starlette.staticfiles import StaticFiles


class _HashedFiles(StaticFiles):
    """Files whose names change with their contents, so a copy never expires."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def add_web_app(app: FastAPI, dist: Path) -> None:
    """Add a route per file in the build, so no request path reaches the disk."""
    index = dist / "index.html"
    if not index.is_file():
        raise RuntimeError(
            f"FRONTEND_DIST has no index.html: {dist}. Run `npm run build` in "
            "frontend/, or unset FRONTEND_DIST to run the API alone."
        )

    def serve(file: Path):
        async def endpoint(_) -> FileResponse:
            # A stale page would point at files the next release removed.
            return FileResponse(file, headers={"Cache-Control": "no-cache"})

        return endpoint

    app.add_route("/", serve(index), include_in_schema=False)
    for file in sorted(dist.iterdir()):
        if file.is_file():
            app.add_route(f"/{file.name}", serve(file), include_in_schema=False)
    app.mount("/assets", _HashedFiles(directory=dist / "assets"))
