# Thin runtime image: no compiler, no sources, just the pre-built binary (see scripts/build-release.sh).
# Build context is dist/ + this file; `scripts/deploy.sh` does it all.

# /data must exist and belong to the non-root user *in the image*, otherwise a fresh named volume
# would come up root-owned and the relay could not write to it. (distroless has no shell to do it.)
#
# Base images are pinned by digest (reproducible builds, no silent base changes). To update:
#   docker pull busybox:1.37 gcr.io/distroless/cc-debian12:nonroot
#   docker image inspect --format '{{index .RepoDigests 0}}' busybox:1.37 gcr.io/distroless/cc-debian12:nonroot
FROM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS data
RUN mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=data --chown=65532:65532 /data /data
COPY --chmod=0755 dist/lemmata-relay /usr/local/bin/lemmata-relay

ENV BIND=0.0.0.0:8080 \
    DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532

# distroless has no curl or shell: the binary probes itself.
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --start-interval=250ms --retries=3 \
  CMD ["/usr/local/bin/lemmata-relay", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/lemmata-relay"]
