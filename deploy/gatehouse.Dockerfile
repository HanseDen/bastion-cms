# Gatehouse-Image (P0-16): nur das statische Binary und das Theme, sonst nichts.
# Kein Paketmanager, keine Shell, kein CA-Bundle, kein tzdata, kein passwd. Gebaut nur ueber
# scripts/build-gatehouse-image.sh, das den Kontext vorbereitet (Binary 0555, Theme 0444,
# Besitzer root) und das Ergebnis prueft.
FROM scratch
COPY gatehouse /gatehouse
COPY theme/ /theme/
USER 65532:65532
ENTRYPOINT ["/gatehouse"]
