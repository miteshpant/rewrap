# syntax=docker/dockerfile:1
# Base images are pinned by digest (Dependabot proposes updates).
#
# Five images from one file, one target each (docs/binaries.md):
#   docker build .                       rewrap: the all-in-one, the server and the agent (default)
#   docker build --target finder .       rewrap-finder only
#   docker build --target scanner .      rewrap-scanner only (read-only)
#   docker build --target remediator .   rewrap-remediator only
#   docker build --target agentwatch .   rewrap-agentwatch only (read-only)
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
# Each set of binaries in its own folder, so each image copies exactly one.
RUN for c in rewrap rewrap-server rewrap-agent; do \
      CGO_ENABLED=0 go build -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=${VERSION}" \
        -o /out/all/$c ./cmd/$c || exit 1; \
    done
RUN for v in finder scanner remediator agentwatch; do \
      CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags rewrap_$v \
        -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=${VERSION}" \
        -o /out/$v/rewrap-$v ./cmd/rewrap || exit 1; \
    done

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS base
COPY --from=build /src/LICENSE /src/LICENSING.md /src/THIRD_PARTY_NOTICES.md /usr/share/doc/rewrap/
COPY --from=build /src/licenses/ /usr/share/doc/rewrap/licenses/
WORKDIR /work

FROM base AS finder
COPY --from=build /out/finder/ /usr/local/bin/
ENTRYPOINT ["rewrap-finder"]
CMD ["--help"]

FROM base AS scanner
COPY --from=build /out/scanner/ /usr/local/bin/
ENTRYPOINT ["rewrap-scanner"]
CMD ["--help"]

FROM base AS remediator
COPY --from=build /out/remediator/ /usr/local/bin/
ENTRYPOINT ["rewrap-remediator"]
CMD ["--help"]

# rewrap-agentwatch: mount the home folders to read, for example
#   docker run --rm -v /home:/home:ro ghcr.io/<owner>/rewrap-agentwatch agents --home ana=/home/ana --no-processes
FROM base AS agentwatch
COPY --from=build /out/agentwatch/ /usr/local/bin/
ENTRYPOINT ["rewrap-agentwatch"]

# The default (last) target: the all-in-one image, unchanged.
FROM base AS all
COPY --from=build /out/all/ /usr/local/bin/
ENTRYPOINT ["rewrap"]
CMD ["--help"]
