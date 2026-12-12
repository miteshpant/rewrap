# syntax=docker/dockerfile:1
# Base images are pinned by digest (Dependabot proposes updates).
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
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
