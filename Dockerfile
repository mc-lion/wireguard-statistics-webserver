# -----------------------------------------------------------------------------
# Stage 1: Build the Go binaries
# -----------------------------------------------------------------------------
FROM golang:1.26-alpine AS builder

# Install build dependencies (git, ca-certificates, etc.)
RUN apk add --no-cache git ca-certificates

WORKDIR /build

# Copy go.mod and go.sum first for caching dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy the source code
COPY main.go ./

# Build the web server
RUN go build -o wg-server main.go

# -----------------------------------------------------------------------------
# Stage 2: Final lightweight image
# -----------------------------------------------------------------------------
FROM alpine:3.19

# Install runtime dependencies: WireGuard tools (wg) and ca-certificates
RUN apk add --no-cache wireguard-tools ca-certificates

# Create a non-root user for security (optional, but recommended)
RUN addgroup -g 1000 wgstats && adduser -u 1000 -G wgstats -D wgstats

WORKDIR /app

# Copy the binaries from the builder stage
COPY --from=builder /build/wg-server /app/

# Copy static files (web interface)
COPY static/ /app/static/

# Copy default configuration examples (users will override them)
COPY config.yaml /app/config.yaml
COPY users.yaml /app/users.yaml

# Ensure binaries are executable
RUN chmod +x /app/wg-server

# Change ownership to the non-root user
RUN chown -R wgstats:wgstats /app

# Switch to the non-root user
USER wgstats

# Expose the web server port (default 8080)
EXPOSE 8080

# Set the entrypoint to a wrapper that can run either service
ENTRYPOINT ["/bin/sh", "-c"]

# Default command: show help
CMD ["echo 'Usage: docker run ... wg-server [config]'"]