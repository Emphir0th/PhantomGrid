FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --system --no-create-home --user-group miguan && install -d -o miguan -g miguan /app/data
COPY pyproject.toml .
COPY miguan/ ./miguan/
RUN python -m pip install --no-cache-dir .
COPY deploy/config.standalone.json deploy/config.sidecar.json ./deploy/
USER miguan
EXPOSE 3001 3002 8080
ENTRYPOINT ["python", "-m", "miguan"]
CMD ["--config", "deploy/config.standalone.json"]
