# QA fixture dependencies only. Production use requires a separately reviewed image.
FROM gradle:8.14.3-jdk17@sha256:ce50078d456e497bc86b76d386503e84aa45416d85069ad66bc072bf07566b25 AS gradle
FROM maven:3.9.9-eclipse-temurin-17@sha256:f58d59b6273e785ac0a4477f6e9b5ba1d7731c75b906c0f7b34076f1851318cc
COPY --from=gradle /opt/gradle /opt/gradle
ENV PATH="/opt/gradle/bin:${PATH}"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && apt-get install -y --no-install-recommends python3 && ln -sf /usr/bin/python3 /usr/local/bin/python && rm -rf /var/lib/apt/lists/*
COPY docker/sandbox-jvm-fixture /fixture
WORKDIR /fixture
RUN mkdir -p /opt/veriops/m2 /opt/veriops/gradle-cache \
 && mvn --batch-mode --no-transfer-progress -Dmaven.repo.local=/opt/veriops/m2 clean verify \
 && gradle --no-daemon --console=plain --gradle-user-home /opt/veriops/gradle-cache clean test \
 && rm -rf /opt/veriops/gradle-cache/daemon /opt/veriops/gradle-cache/workers \
 && find /opt/veriops/gradle-cache -name '*.lock' -delete \
 && chmod -R a+rX /opt/veriops
WORKDIR /
USER 65534:65534
