# --- build stage ---------------------------------------------------------
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/corvus ./cmd/corvus

# --- runtime stage -------------------------------------------------------
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 corvus
WORKDIR /app
COPY --from=build /out/corvus /usr/local/bin/corvus
USER corvus
VOLUME ["/app/data"]

# Standard mail + web ports (map COR_*_ADDR to these in compose/run).
EXPOSE 25 587 465 143 993 110 995 8025

ENTRYPOINT ["corvus"]
CMD ["serve"]
