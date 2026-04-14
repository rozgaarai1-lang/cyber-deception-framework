FROM python:3.12-slim
WORKDIR /app
RUN pip install httpx
COPY demo/seed_demo.py .
ENTRYPOINT ["python", "seed_demo.py"]
