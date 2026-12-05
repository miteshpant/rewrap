# syntax=docker/dockerfile:1
# Base images are pinned by digest (Dependabot proposes updates).
FROM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN for c in rewrap rewrap-server rewrap-agent; do \
      CGO_ENABLED=0 go build -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=${VERSION}" \
        -o /out/$c ./cmd/$c || exit 1; \
    done

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /src/LICENSE /src/LICENSING.md /src/THIRD_PARTY_NOTICES.md /usr/share/doc/rewrap/
COPY --from=build /src/licenses/ /usr/share/doc/rewrap/licenses/
WORKDIR /work
ENTRYPOINT ["rewrap"]
CMD ["--help"]
