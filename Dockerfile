# Anmeldung für Gegenfrage (quiz.stymhd.de). Konten liegen im Volume /data, GF_SCHLUESSEL kommt aus der Umgebung.
FROM python:3.12-alpine
WORKDIR /opt/gegenfrage
COPY server.py ./
COPY web ./web
RUN mkdir -p /data && adduser -D -H gf && chown gf /data
ENV GF_DATEN=/data GF_PORT=8780 GF_SPIEL=https://spiel.stymhd.de PYTHONUNBUFFERED=1
USER gf
EXPOSE 8780
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8780/api/lebt >/dev/null || exit 1
CMD ["python", "server.py"]
