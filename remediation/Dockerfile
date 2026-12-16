FROM python:3.13-slim
RUN pip install --no-cache-dir boto3==1.45.1
WORKDIR /app
COPY handlers.py runner.py ./
USER 10001
CMD ["python", "runner.py"]
