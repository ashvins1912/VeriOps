FROM node:22-bookworm-slim AS frontend
WORKDIR /build
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 veriops && useradd -m -u 10001 -g 10001 veriops
WORKDIR /app
COPY pyproject.toml ./
COPY src/ src/
RUN pip install --no-cache-dir '.[enterprise]'
COPY --from=frontend /build/dist frontend/dist
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python","-m","veriops.enterprise"]
CMD ["serve","--host","0.0.0.0","--port","8080"]
