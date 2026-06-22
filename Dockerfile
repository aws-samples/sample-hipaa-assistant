# syntax=docker/dockerfile:1
# Multi-stage build: compile a static binary, then ship it on a minimal,
# non-root distroless base. Used directly (docker build/run) and by action.yml.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hipaa-assistant ./cmd/hipaa-assistant

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hipaa-assistant /usr/local/bin/hipaa-assistant
ENTRYPOINT ["hipaa-assistant"]
