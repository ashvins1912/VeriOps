# QA fixture dependencies only. Production use requires a separately reviewed image.
FROM gradle:9.9.4-jdk17-noble@sha256:1a9b15ad1edcf19a616db93798c05633a7b2d9617e582b66ead08152c80f4701 AS gradle
FROM maven:3.10.2-eclipse-temurin-17-noble@sha256:16ff175ba1822eff01ae044ba601b7af5847ff8f18274105b6b474e9cbbc9874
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
