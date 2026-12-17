# syntax=docker/dockerfile:1
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/station-core ./cmd/station-core

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/identity-admin ./cmd/identity-admin

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/oauth-rotate ./cmd/oauth-rotate
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/station-core /station-core
COPY --from=build /out/identity-admin /identity-admin
COPY --from=build /out/oauth-rotate /oauth-rotate
ENV STATION_LISTEN_ADDR=0.0.0.0:5050
EXPOSE 5050
USER 65532:65532
ENTRYPOINT ["/station-core"]
CMD ["serve"]
