FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY sentinel ./sentinel
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 sentinel && mkdir /data && chown sentinel:sentinel /data
USER sentinel
# Run a read-only API inside the container; publish to localhost only.
EXPOSE 8000
CMD ["python", "-c", "import os,uvicorn; from sentinel.api import create_app; uvicorn.run(create_app('/data/sentinel.sqlite',os.environ.get('SENTINEL_TOKEN')),host='0.0.0.0',port=8000)"]
