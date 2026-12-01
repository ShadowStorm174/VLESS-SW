FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sw-server ./cmd/sw-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sw-server /usr/local/bin/sw-server
EXPOSE 443/tcp 443/udp
ENTRYPOINT ["/usr/local/bin/sw-server"]
CMD ["-config", "/etc/vless-sw/server.yaml"]
