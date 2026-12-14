FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/

RUN pip install --no-cache-dir . && \
    useradd --create-home --uid 10001 redteam && \
    rm -rf /root/.cache
USER redteam
WORKDIR /home/redteam

# Apache-2.0 wheel only — src/ee/ is excluded from the installed package.
ENTRYPOINT ["redteam-ai"]
CMD ["--help"]
