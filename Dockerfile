# One Dockerfile, two explicit runtime profiles. Default: local dashboard.
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS frontend
COPY constraints/npm-cli.json scripts/fetch_npm_distribution.mjs /tmp/npm-refresh/
RUN node /tmp/npm-refresh/fetch_npm_distribution.mjs /tmp/npm-refresh/npm-cli.json /tmp/npm-refresh/npm.tgz \
 && mkdir -p /opt/reviewed-npm/lib/node_modules/npm /opt/reviewed-npm/bin \
 && tar -xzf /tmp/npm-refresh/npm.tgz --strip-components=1 -C /opt/reviewed-npm/lib/node_modules/npm \
 && ln -s ../lib/node_modules/npm/bin/npm-cli.js /opt/reviewed-npm/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /opt/reviewed-npm/bin/npx \
 && test "$(node /opt/reviewed-npm/lib/node_modules/npm/bin/npm-cli.js --version)" = "11.21.3" \
 && rm -rf /tmp/npm-refresh
ENV PATH="/opt/reviewed-npm/bin:${PATH}"
# Partial security remediation only: 7.5.24 does not meet the remaining 8.x advisory floors.
RUN mkdir -p /tmp/veriops-tar-eval \
 && node -e "(async()=>{const fs=require('node:fs');const crypto=require('node:crypto');const base='https://registry.npmjs.org/tar';const version='7.5.24';const url=base+'/-/tar-'+version+'.tgz';const integrity='sha512-to/OxuCk5DeVONcjjODT7aeoRq5NIPPlfPc0tNML+wLlnf6u5BcJz97Uukv3pT3jzorkFhUevylkAiBr+ZmV2w==';async function read(u,limit){const r=await fetch(u,{redirect:'error',signal:AbortSignal.timeout(60000)});if(!r.ok||!r.body)throw Error('registry response');let size=0;const chunks=[];for await(const p of r.body){size+=p.byteLength;if(size>limit)throw Error('download budget');chunks.push(p)}return Buffer.concat(chunks)}const m=JSON.parse(await read(base+'/'+version,2097152));if(m.name!=='tar'||m.version!==version||m.dist.tarball!==url||m.dist.integrity!==integrity)throw Error('registry metadata mismatch');const b=await read(url,16777216);if('sha512-'+crypto.createHash('sha512').update(b).digest('base64')!==integrity)throw Error('integrity mismatch');fs.writeFileSync('/tmp/veriops-tar-eval/tar.tgz',b,{flag:'wx'});fs.writeFileSync('/tmp/veriops-tar-eval/registry-lock.json',JSON.stringify({name:m.name,version,tarball:url,integrity,dependencies:m.dependencies},null,2))})().catch(e=>{console.error(e);process.exit(1)})" \
 && mkdir /tmp/veriops-tar-eval/candidate \
 && tar -xzf /tmp/veriops-tar-eval/tar.tgz --strip-components=1 -C /tmp/veriops-tar-eval/candidate \
 && node -e "const fs=require('node:fs');const path=require('node:path');const root='/opt/reviewed-npm/lib/node_modules/npm/node_modules';const old=require(root+'/tar/package.json');const next=require('/tmp/veriops-tar-eval/candidate/package.json');const semver=require(root+'/semver');if(old.version!=='7.5.22'||next.name!=='tar'||next.version!=='7.5.24')throw Error('wrong archive');for(const [name,range] of Object.entries(next.dependencies||{})){if(!/^[a-z0-9@/_-]+$/.test(name)||name.includes('..'))throw Error('dependency name');const f=path.join(root,name,'package.json');if(!fs.existsSync(f)||!semver.satisfies(require(f).version,range))throw Error('bundled dependency incompatible: '+name)}" \
 && rm -rf /opt/reviewed-npm/lib/node_modules/npm/node_modules/tar \
 && mv /tmp/veriops-tar-eval/candidate /opt/reviewed-npm/lib/node_modules/npm/node_modules/tar \
 && node -e "const p=require('/opt/reviewed-npm/lib/node_modules/npm/node_modules/tar/package.json');if(p.version!=='7.5.24')throw Error('wrong tar');require('/opt/reviewed-npm/lib/node_modules/npm/node_modules/tar')" \
 && test "$(npm --version)" = "11.21.3" \
 && rm -rf /tmp/veriops-tar-eval
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && apt-get install -y --no-install-recommends git ca-certificates python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 veriops && useradd -m -u 10001 -g 10001 veriops
RUN python3 -m venv /opt/veriops-venv
ENV PATH="/opt/veriops-venv/bin:${PATH}"
RUN python -c "import sys; assert sys.version_info[:2] == (3, 12)"
WORKDIR /app
COPY constraints/runtime-pip-hashed.txt /tmp/runtime-pip-hashed.txt
RUN python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --no-deps -r /tmp/runtime-pip-hashed.txt \
 && python -c "from importlib.metadata import version; assert version('pip') == '26.3.1' and version('setuptools') == '81.0.0'" \
 && rm /tmp/runtime-pip-hashed.txt
COPY pyproject.toml ./
COPY src/ src/
COPY --from=frontend /build/dist frontend/dist

# Retains the enterprise QA deployment contract; select --target enterprise.
FROM runtime AS enterprise
# Enterprise is an immutable application runtime, not a package-install environment.
# The local/test target retains its installer tools for supported adapters.
RUN python -m pip install --no-cache-dir --no-build-isolation '.[enterprise]' \
 && python -m pip check \
 && python -m pip uninstall -y setuptools pip \
 && python -c "import importlib.util; import veriops.enterprise, fastapi, psycopg, jwt; assert importlib.util.find_spec('pip') is None and importlib.util.find_spec('setuptools') is None"
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python","-m","veriops.enterprise"]
CMD ["serve","--host","0.0.0.0","--port","8080"]

FROM runtime AS local
COPY constraints/ci-linux-py3.12-hashed.txt /tmp/local-python-hashed.txt
COPY constraints/uv-runtime-hashed.txt /tmp/uv-runtime-hashed.txt
COPY --from=frontend /usr/local/bin/node /usr/local/bin/node
COPY --from=frontend /opt/reviewed-npm/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && if [ "$(uname -m)" = "x86_64" ]; then \
      python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple --only-binary=:all: --require-hashes -r /tmp/local-python-hashed.txt \
      && python -m pip --isolated install --no-cache-dir --no-index --no-deps --no-build-isolation '.[test,mcp]'; \
    else \
      echo 'Non-x86_64 local build: platform wheel lock not yet approved; development only' >&2 \
      && python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple --no-build-isolation '.[test,mcp]'; \
    fi \
 && python -m pip check \
 && if [ "$(uname -m)" = "x86_64" ]; then \
      python -m pip --isolated install --no-cache-dir --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --no-deps -r /tmp/uv-runtime-hashed.txt \
      && python -c "from importlib.metadata import version; assert version('uv') == '0.13.15'" \
      && uv --version \
      && uv --no-config pip check --offline --python /opt/veriops-venv/bin/python \
      && python -m pip uninstall -y pip \
      && python -c "import importlib.util; assert importlib.util.find_spec('pip') is None" \
      && uv --no-config pip check --offline --python /opt/veriops-venv/bin/python; \
    fi \
 && rm /tmp/local-python-hashed.txt /tmp/uv-runtime-hashed.txt \
 && install -d -m 0700 -o 10001 -g 10001 /app/.veriops
# Browser QA is included by default; skip only for a smaller static/CLI image.
ARG INSTALL_BROWSER=1
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers
COPY --from=frontend /build/node_modules frontend/node_modules
COPY frontend/package.json frontend/package.json
RUN if [ "$INSTALL_BROWSER" = "1" ]; then \
      node frontend/node_modules/playwright/cli.js install --with-deps chromium \
      && chmod -R a+rX /opt/playwright-browsers \
      && rm -rf /var/lib/apt/lists/*; \
    elif [ "$INSTALL_BROWSER" != "0" ]; then exit 1; fi
USER 10001:10001
# Relay only. The actual HTTP server remains on 127.0.0.1 inside the container.
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 CMD ["python","-m","veriops.container_local","--healthcheck"]
ENTRYPOINT ["python","-m","veriops.container_local"]
