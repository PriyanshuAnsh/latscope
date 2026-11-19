# Release image. Generated bpf2go files are committed, so no clang is needed.
# Build from the repo root: docker build -f deploy/Dockerfile -t latscope .
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/latscope ./cmd/latscope

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/latscope /latscope
ENTRYPOINT ["/latscope"]
CMD ["run"]
