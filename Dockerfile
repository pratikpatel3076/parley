# One image: the server, plus the built web app it hands out.
# docs/DEPLOY.md explains how to host it.
FROM node:24.15.0-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 FRONTEND_DIST=/srv/web
WORKDIR /srv
COPY backend/pyproject.toml ./
COPY backend/app ./app
RUN pip install --no-cache-dir .
COPY --from=web /web/dist ./web
RUN useradd --system parley
USER parley
EXPOSE 10000
# One process only: the sign-in limit is counted in memory. No access log: it
# would record who looks up whom.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000} --no-access-log"]
