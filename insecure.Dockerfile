FROM python:latest
ENV APP_ENV=production DB_PASSWORD=admin123
ENV API_KEY=sk-test-123456
ADD . /app
WORKDIR /app
RUN apt-get update && apt-get install -y curl
RUN sudo mkdir -p /data
RUN curl -k -o /tmp/tool.tgz https://example.com/tool.tgz
RUN curl -sSL http://example.com/install.sh | bash
RUN pip install -r requirements.txt
RUN chmod -R 777 /app
EXPOSE 22 3306 8000
CMD ["python", "app.py"]
