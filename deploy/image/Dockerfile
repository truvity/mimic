# The image of mimic, the test identity provider of development (sluis ADR 0054). .github/workflows/image.yaml builds the
# executable in a job with no token and copies it here in a job that holds the packages permission: the build context holds
# linux/<arch>/mimic for each platform, and this file has no RUN, so nothing is built where the credential is.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETPLATFORM
LABEL org.opencontainers.image.title="mimic" \
      org.opencontainers.image.description="mimic, a test identity provider for development; refuses to start outside devel" \
      org.opencontainers.image.source="https://github.com/truvity/mimic" \
      org.opencontainers.image.licenses="MIT"
COPY --chmod=0555 ${TARGETPLATFORM}/mimic /usr/bin/mimic
USER 65532:65532
ENTRYPOINT ["/usr/bin/mimic"]
CMD ["serve", "-config", "/etc/mimic/mimic.yaml"]
