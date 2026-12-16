FROM python:3.13-slim
RUN pip install --no-cache-dir streamlit==1.52.1 duckdb==2.0.1 boto3==1.45.1 plotly==6.5.0 pandas==2.3.3
WORKDIR /app
COPY app.py posture_lake.py ./
USER 10001
CMD ["streamlit", "run", "app.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true", "--browser.gatherUsageStats=false"]
