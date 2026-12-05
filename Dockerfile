# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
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

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /src/LICENSE /src/LICENSING.md /src/THIRD_PARTY_NOTICES.md /usr/share/doc/rewrap/
COPY --from=build /src/licenses/ /usr/share/doc/rewrap/licenses/
WORKDIR /work
ENTRYPOINT ["rewrap"]
CMD ["--help"]
