FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl jq openssl xxd procps && rm -rf /var/lib/apt/lists/* \
 && useradd -m -d /work tester
USER tester
WORKDIR /work
CMD ["sleep", "infinity"]
