# Self-contained multi-stage build of the enki-mcp stdio MCP server, for
# consumers that build from the repository root Dockerfile (for example the
# Docker MCP Registry, which builds and hosts mcp/enki-mcp). goreleaser's
# ghcr.io images use Dockerfile.mcp instead, staging pre-cross-compiled
# binaries with release ldflags.
FROM golang:1.27-bookworm AS build
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w \
        -X github.com/yogenpoonudurai/enki/internal/version.Version=${VERSION} \
        -X github.com/yogenpoonudurai/enki/internal/version.Commit=${COMMIT} \
        -X github.com/yogenpoonudurai/enki/internal/version.Date=${DATE}" \
      -o /out/enki-mcp ./cmd/enki-mcp

# The io.modelcontextprotocol.server.name label matches Dockerfile.mcp so any
# build of this image is verifiable against the MCP Registry package entry.
FROM gcr.io/distroless/static:nonroot
LABEL io.modelcontextprotocol.server.name="io.github.yogenpoonudurai/enki"
COPY --from=build /out/enki-mcp /usr/local/bin/enki-mcp
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/enki-mcp"]
