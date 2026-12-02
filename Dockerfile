FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DHCPLAB_HOST=0.0.0.0 \
    DHCPLAB_PORT=8080 \
    DHCPLAB_CONFIG=/app/config/lab.json

WORKDIR /app

# No third-party dependencies: the app is stdlib-only.
COPY dhcplab/ /app/dhcplab/
COPY config/ /app/config/

EXPOSE 8080

# Run as an unprivileged user. UDP listeners bind to high ports allocated
# at runtime, so no extra capabilities are needed.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin lab && \
    chown -R lab:lab /app
USER lab

CMD ["python3", "-m", "dhcplab.server"]
