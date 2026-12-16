FROM python:3.13-slim
RUN pip install --no-cache-dir boto3==1.45.1
WORKDIR /app
COPY seed_aws.py .
CMD ["python", "seed_aws.py"]
