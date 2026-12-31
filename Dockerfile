FROM python:3.13-slim AS base
RUN useradd --create-home --uid 10001 agentfuse && mkdir /data && chown agentfuse /data
WORKDIR /app
COPY agentfuse.py dashboard.html ./
USER agentfuse
ENV HOST=0.0.0.0 PORT=8787 AGENTFUSE_DB=/data/agentfuse.db PYTHONUNBUFFERED=1
EXPOSE 8787
VOLUME /data
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/health',timeout=2)"
CMD ["python", "agentfuse.py"]

# Dev: same image, source bind-mounted (see compose `dev` profile)
FROM base AS dev
