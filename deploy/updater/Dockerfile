# Updater-Sidecar: der Einzige mit Zugriff auf den Docker-Socket. Kein Port, kein Webserver.
FROM docker:27-cli
RUN apk add --no-cache curl jq
COPY updater.sh /usr/local/bin/updater.sh
RUN chmod 0755 /usr/local/bin/updater.sh
ENTRYPOINT ["/usr/local/bin/updater.sh"]
