FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin brahmastra
WORKDIR /app
COPY --chown=brahmastra:brahmastra . /app
USER brahmastra

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "cli.py"]
