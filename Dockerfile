FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py init_db.py ./
# La app no corre como root dentro del contenedor
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser
EXPOSE 5000
CMD ["sh", "-c", "python init_db.py && python app.py"]
