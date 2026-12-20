# Mason-Image (P0-16): nur das statische Binary, fuer Migrations- und Einrichtungs-Jobs.
# Kein Paketmanager, keine Shell, kein CA-Bundle. Gebaut nur ueber
# deploy/test/build-mason-image.sh, das den Kontext vorbereitet und das Ergebnis prueft.
FROM scratch
COPY mason /mason
USER 65532:65532
ENTRYPOINT ["/mason"]
