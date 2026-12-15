# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements/lock.txt ./requirements/lock.txt
RUN pip install -r requirements/lock.txt
COPY pyproject.toml README.md ./
COPY osint ./osint
RUN pip install --no-deps .

FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libimage-exiftool-perl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 osint
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1
USER osint
WORKDIR /home/osint
VOLUME ["/home/osint/out"]
ENTRYPOINT ["osint"]
