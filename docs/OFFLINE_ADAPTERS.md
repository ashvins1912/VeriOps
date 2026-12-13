# Offline verification adapter coverage

The opt-in Docker execution mode now supports pytest, Node, Maven, Gradle and
Playwright with immutable, operator-approved local image IDs. JVM adapters
require VERIOPS_JVM_SANDBOX_IMAGE containing the approved JDK, build tool and
prewarmed dependency cache at /opt/veriops/m2 or /opt/veriops/gradle-cache.
The included JVM Dockerfile is a synthetic JUnit fixture image, not a general
production dependency image. Build and review project-specific images before
use; dependency preparation happens at image build, never implicitly at runtime.
Node or Playwright projects with package.json require a reviewed package-lock
and matching /opt/veriops/node-lock.sha256 plus /opt/veriops/node_modules in
the approved image. Dependency-free browser fixtures can use the default
local image with installed Playwright and Chromium.

The container has no host network or published ports; browser commands and
local app readiness run inside the same isolated network namespace. JVM builds
use explicit offline mode. All use non-root, no capabilities, no-new-privileges,
read-only image and source mounts, bounded writable tmpfs, process/memory/time
limits and a bounded evidence file. Larger JVM/browser workloads have 1 GiB
tmpfs and 1.5 GiB memory limits. JVM file writes are capped at 256 MiB
per file to accommodate compiler caches; only evidence up to 8 MiB is accepted.
Missing dependencies or reports fail closed.
Browser offline mode exports ordinary JUnit evidence, not native-mode detailed
browser diagnostics. No automatic native fallback or target mutation occurs.

These controls do not provide VM-grade isolation or prove test evidence
independent of malicious reviewed test code. Review image contents, host
Docker trust, source snapshot races and resource sizing before production use.
