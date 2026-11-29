FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV AEGIS_HOST=0.0.0.0
EXPOSE 8501 8000
CMD ["python", "run.py"]
